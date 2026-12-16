"""A4 (batch items S1 and A25-13): the rate limiter prunes in amortized O(1), and both servers
listen with a backlog of 128.

ConnectionState.check_rate (src/dos/detection_server.py) rebuilt the source's whole timestamp
list with a comprehension on every request, under the global lock, and _decay_once did the same.
The change keeps each source's stamps in a deque in value order and pops expired stamps from the
left. Decisions, counters, the time.time() reads and the lock must stay identical.

_FrozenConnectionState holds the pre-change check_rate and _decay_once, copied verbatim from
src/dos/detection_server.py at 62577e6; everything else is inherited. The equivalence test drives
it and the real class side by side through >= 10,000 seeded requests per configuration from six
sources: same-timestamp bursts, steps landing exactly on an earlier stamp + window and one tick
past it, jumps past the window, wall-clock steps backwards (the laptop's WSL clock steps) and
non-dyadic steps.

A25-13: both servers called listen(5). LISTEN_BACKLOG = 128 is read back from the kernel:
TCP_INFO's tcpi_sacked holds a listening socket's backlog (linux tcp_get_info).
"""
import contextlib
import io
import logging
import os
import random
import signal
import socket
import statistics
import struct
import sys
import threading
import time
import types
from collections import Counter, defaultdict
from typing import Tuple
from unittest import mock

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
import src.pow.server as pow_server  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402


# --------------------------------------------------------------------------- frozen reference

class _FrozenConnectionState(ds.ConnectionState):
    """ConnectionState with the pre-change prune. check_rate and _decay_once are copied verbatim
    from src/dos/detection_server.py at 62577e6 (lines 473-551 and 603-645)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._connection_tracker = defaultdict(list)

    def check_rate(self, ip_address: str) -> Tuple[int, bool, bool, int, int]:
        """
        Checks an IP's connection rate. This is the core rate-limiting logic.
        It is called by ClientHandler on *every* new connection.

        Registers an in-flight handler for this source; the caller MUST pair every
        call with `note_handler_finished(ip)` in a finally block.

        Returns:
            - connection_num: The sequential connection number for this IP.
            - needs_challenge: True if the IP exceeded the rate limit.
            - is_first_offense: True if this is the *first* time this IP was flagged.
            - connection_count: The number of connections from this IP in the window.
            - escalation_index: The decayed per-source escalation index, which is
              what drives the difficulty growth model.
        """
        with self._lock:
            current_time = time.time()

            # 1. Increment sequential counter for this IP
            self._ip_connection_counter[ip_address] += 1
            connection_num = self._ip_connection_counter[ip_address]

            # 1b. Record liveness. Done under the same lock as the counter update
            # so the decay/GC loop can never observe a source as idle between a
            # request arriving and its handler being registered.
            self._last_seen[ip_address] = current_time
            self._live_handlers[ip_address] += 1

            # 2. Add current connection timestamp
            self._connection_tracker[ip_address].append(current_time)

            # 3. Prune old timestamps from this IP's list
            # This keeps the list only contains timestamps within the [current_time - time_window, current_time] range
            self._connection_tracker[ip_address] = [
                ts for ts in self._connection_tracker[ip_address]
                if current_time - ts <= self.time_window
            ]
            connection_count = len(self._connection_tracker[ip_address])

            # 4. Make decision: flag, unflag, or do nothing
            is_first_offense = False
            if connection_count > self.max_conn_per_ip:
                # IP is over the limit, it needs a challenge
                needs_challenge = True
                # Escalate. This is the only place the index grows; it decays
                # only in the decay loop, never as a side effect of a single
                # well-behaved request.
                self._escalation[ip_address] += 1.0
                if ip_address not in self._flagged_ips:
                    # This is the first time we've flagged them in this period
                    self._flagged_ips.add(ip_address)
                    is_first_offense = True
            elif self.sticky_flag:
                # Sticky mode: the flag survives an at-or-below-threshold request.
                # A throttled source necessarily drops below the rate limit, so
                # clearing the flag here would stop challenging it precisely
                # because the throttling worked. Unflagging is the decay loop's job.
                needs_challenge = ip_address in self._flagged_ips
            else:
                # IP is within the limit
                needs_challenge = False
                if ip_address in self._flagged_ips:
                    # IP was flagged but is now behaving, so unflag them
                    self._unflag_ip(ip_address, "connection rate normal")

            escalation_index = int(self._escalation[ip_address])

            # Enforce the bounded-state budget on the way out, so an arrival
            # burst from many sources cannot grow the tables without limit.
            # Only once a slack margin is exceeded: eviction sorts the tracked
            # set, so running it on every request at steady-state overflow would
            # put an O(n log n) pass on the hot path. Evicting back to the budget
            # in one go amortises that to once per 10% growth.
            if len(self._last_seen) > self.max_tracked_sources * 1.1:
                self._enforce_source_budget()

            return (connection_num, needs_challenge, is_first_offense,
                    connection_count, escalation_index)

    def _decay_once(self):
        """One decay + garbage-collection pass. Separated from the loop so it can
        be driven directly by tests without waiting on the interval."""
        current_time = time.time()
        with self._lock:
            # Union of every source we hold any state for.
            tracked = set(self._connection_tracker) | set(self._escalation) | set(self._last_seen)
            for ip in tracked:
                # 1. Prune old timestamps -- rate limiting is unchanged.
                if ip in self._connection_tracker:
                    self._connection_tracker[ip] = [
                        ts for ts in self._connection_tracker[ip]
                        if current_time - ts <= self.time_window
                    ]
                    if not self._connection_tracker[ip]:
                        del self._connection_tracker[ip]

                idle_for = current_time - self._last_seen.get(ip, 0.0)
                live = self._live_handlers.get(ip, 0)

                # 2. Decay: halve the escalation index for sources that have
                # been silent for a full interval and have nothing in flight.
                # A source with a live handler is mid-VDF, not idle.
                if live == 0 and idle_for >= self.decay_interval and self._escalation.get(ip, 0.0) > 0.0:
                    self._escalation[ip] /= 2.0

                    # 3. Below 1 the index no longer represents an offence.
                    if self._escalation[ip] < 1.0:
                        self._escalation[ip] = 0.0
                        self._unflag_ip(ip, "escalation decayed")

                # 4. GC only once the source is quiet, fully decayed and past
                # the TTL. The TTL is set well above any plausible single VDF
                # evaluation so that throttling a source can never destroy the
                # state that produced the throttling.
                expired = idle_for > self.escalation_ttl
                # Belt and braces: a leaked live-handler count must not pin a
                # source forever, so a long-silent source is evicted anyway.
                force = idle_for > (10 * self.escalation_ttl)
                if force or (live == 0 and self._escalation.get(ip, 0.0) == 0.0 and expired):
                    self._forget_source(ip)

            self._enforce_source_budget()


# --------------------------------------------------------------------------- equivalence

class _Clock:
    """time.time() for both classes: the driver sets `now`; `reads` counts the calls."""

    def __init__(self, now):
        self.now = now
        self.reads = 0

    def __call__(self):
        self.reads += 1
        return self.now


class _CountingLock:
    """The state lock, counting its acquisitions."""

    def __init__(self):
        self._lock = threading.Lock()
        self.acquired = 0

    def acquire(self, *args, **kwargs):
        got = self._lock.acquire(*args, **kwargs)
        if got:
            self.acquired += 1
        return got

    def release(self):
        self._lock.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
        return False


def _state(cs):
    """Everything the limiter holds; each source's stamps as a multiset (their order is not state)."""
    return {
        "stamps": {ip: sorted(stamps) for ip, stamps in cs._connection_tracker.items()},
        "flagged": set(cs._flagged_ips),
        "counter": dict(cs._ip_connection_counter),
        "escalation": dict(cs._escalation),
        "last_seen": dict(cs._last_seen),
        "live": dict(cs._live_handlers),
    }


TICK = 1.0 / 64          # most steps are whole ticks, so stamp + window lands exactly
CLOCK_START = 2.0 ** 20  # the whole run stays in one binade: differences are exact (Sterbenz)
SOURCES = [f"10.0.0.{i}" for i in range(1, 7)]
REQUESTS = 10_000
CONFIGS = {
    # name: (time_window, max_conn_per_ip, sticky_flag, max_tracked_sources)
    "short-window": (5, 3, False, 10_000),
    "short-window-sticky": (5, 3, True, 10_000),
    "long-window-with-eviction": (60, 10, False, 4),
}


def _step(rng, clock, window, earlier_stamp, kinds):
    """Moves the clock before a request and counts the kind of step."""
    r = rng.random()
    if r < 0.30:
        kind, delta = "burst", 0.0
    elif r < 0.55:
        kind, delta = "small", rng.randint(1, 8) * TICK
    elif r < 0.65 and earlier_stamp is not None and earlier_stamp + window >= clock.now:
        # Exactly on an earlier stamp of this source + window (kept: the difference equals
        # the window), or one tick past it (dropped).
        if rng.random() < 0.5:
            kind, target = "boundary", earlier_stamp + window
        else:
            kind, target = "past_boundary", earlier_stamp + window + TICK
        delta = target - clock.now
    elif r < 0.73:
        kind, delta = "jump_past_window", window + rng.randint(1, 3 * 64) * TICK
    elif r < 0.80:
        kind, delta = "backward", -rng.choice([1, 8, 64, 32 * 64]) * TICK
    elif r < 0.85:
        kind, delta = "non_dyadic", rng.choice([0.1, 0.3, 0.7, 1.1])
    else:
        kind, delta = "medium", rng.randint(16, 256) * TICK
    clock.now += delta
    kinds[kind] += 1


def _timed(cs, lock, clock, method, *args):
    reads, acquired = clock.reads, lock.acquired
    result = getattr(cs, method)(*args)
    return result, clock.reads - reads, lock.acquired - acquired


@pytest.mark.parametrize("config", sorted(CONFIGS))
def test_check_rate_matches_the_frozen_reference(config):
    window, max_conn, sticky, max_sources = CONFIGS[config]
    rng = random.Random(f"A4-{config}")
    clock = _Clock(CLOCK_START)
    kwargs = dict(selector_mode=ds.SELECTOR_MODE_STATELESS, decay_interval=window,
                  escalation_ttl=4 * window, max_tracked_sources=max_sources, sticky_flag=sticky)
    old = _FrozenConnectionState(window, max_conn, mock.MagicMock(), **kwargs)
    new = ds.ConnectionState(window, max_conn, mock.MagicMock(), **kwargs)
    old._lock, new._lock = _CountingLock(), _CountingLock()
    kinds, stamps_by_source = Counter(), {ip: [] for ip in SOURCES}
    deferred, previous, state_checks = [], None, 0
    # (stdout: _enforce_source_budget prints every eviction)
    with mock.patch.object(time, "time", clock), contextlib.redirect_stdout(io.StringIO()):
        for i in range(REQUESTS):
            ip = previous if previous is not None and rng.random() < 0.5 else rng.choice(SOURCES)
            previous = ip
            recent = stamps_by_source[ip][-8:]
            _step(rng, clock, window, rng.choice(recent) if recent else None, kinds)
            if max(old._connection_tracker.get(ip, ()), default=float("-inf")) > clock.now:
                kinds["stamp_before_later_ones"] += 1  # a backward step into a live window
            a, old_reads, old_locks = _timed(old, old._lock, clock, "check_rate", ip)
            b, new_reads, new_locks = _timed(new, new._lock, clock, "check_rate", ip)
            assert a == b, (config, i, ip, a, b)
            assert (old_reads, old_locks) == (new_reads, new_locks) == (1, 1), (config, i)
            stamps_by_source[ip].append(clock.now)
            # Release the handler at once, or keep it in flight for a while.
            if rng.random() < 0.1:
                deferred.append(ip)
            else:
                old.note_handler_finished(ip)
                new.note_handler_finished(ip)
            if deferred and rng.random() < 0.2:
                held = deferred.pop(rng.randrange(len(deferred)))
                old.note_handler_finished(held)
                new.note_handler_finished(held)
            if i % 37 == 36:
                _, old_reads, old_locks = _timed(old, old._lock, clock, "_decay_once")
                _, new_reads, new_locks = _timed(new, new._lock, clock, "_decay_once")
                assert (old_reads, old_locks) == (new_reads, new_locks) == (1, 1), (config, i)
                assert _state(old) == _state(new), (config, i)
                state_checks += 1
            elif i % 97 == 96:
                assert _state(old) == _state(new), (config, i)
                state_checks += 1
        for held in deferred:
            old.note_handler_finished(held)
            new.note_handler_finished(held)
        assert _state(old) == _state(new), config
    # The sequence really holds what the contract asks for.
    assert kinds["burst"] >= 2000, kinds
    assert kinds["boundary"] >= 100 and kinds["past_boundary"] >= 100, kinds
    assert kinds["backward"] >= 300 and kinds["jump_past_window"] >= 300, kinds
    assert kinds["non_dyadic"] >= 200, kinds
    assert kinds["stamp_before_later_ones"] >= 100, kinds
    assert state_checks >= 300, state_checks
    print(f"{config}: {REQUESTS} requests, {dict(sorted(kinds.items()))}, {state_checks} state checks")


# --------------------------------------------------------------------------- per-request cost

def _median_check_rate_cost(entries, calls=2000):
    """Median seconds per check_rate call with `entries` stamps in the window; each call ages one
    stamp out, so the window stays full."""
    window = 600
    step = window / entries
    clock = _Clock(CLOCK_START)
    cs = ds.ConnectionState(window, 10 ** 9, mock.MagicMock(), selector_mode=ds.SELECTOR_MODE_STATELESS)
    ip = "10.0.0.1"
    first = clock.now - window + step
    cs._connection_tracker[ip] = cs._connection_tracker.default_factory(first + k * step for k in range(entries))
    timings = []
    with mock.patch.object(time, "time", clock):
        for _ in range(calls):
            clock.now += step
            t0 = time.perf_counter()
            cs.check_rate(ip)
            timings.append(time.perf_counter() - t0)
            cs.note_handler_finished(ip)
    assert abs(len(cs._connection_tracker[ip]) - entries) <= 2
    return statistics.median(timings)


def test_per_request_cost_does_not_grow_with_the_window():
    """S1: with 22,500 stamps in the window a request costs at most twice what it costs with 100."""
    small = min(_median_check_rate_cost(100) for _ in range(3))
    large = min(_median_check_rate_cost(22_500) for _ in range(3))
    assert large <= 2 * small, (small, large)


# --------------------------------------------------------------------------- listen backlog

_TCP_LISTEN = 10  # include/net/tcp_states.h
_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")


def _listen_state(sock):
    """(tcpi_state, tcpi_sacked) from TCP_INFO; for a listening socket linux's tcp_get_info
    reports the backlog (sk_max_ack_backlog) in tcpi_sacked."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return info[0], struct.unpack_from("I", info, 28)[0]


def test_both_servers_use_one_backlog_of_128():
    assert ds.LISTEN_BACKLOG == 128
    assert pow_server.LISTEN_BACKLOG is ds.LISTEN_BACKLOG


def test_the_pow_server_listens_with_the_backlog():
    stub = types.SimpleNamespace(host="127.0.0.1", port=0, server_socket=None, server_running=True,
                                 _close_output_files=lambda: None)
    pow_server.PoWServer._bind(stub)
    try:
        assert _listen_state(stub.server_socket) == (_TCP_LISTEN, 128)
    finally:
        stub.server_socket.close()


def test_the_detection_server_listens_with_the_backlog(tmp_path, monkeypatch):
    """A real Server.start() on the main thread (it installs signal handlers); a helper thread
    reads the listening socket's backlog, then requests the shutdown."""
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    monkeypatch.setattr(ds.logging, "shutdown", lambda: None)  # _cleanup() would close pytest's handlers
    saved = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    with contextlib.redirect_stdout(io.StringIO()):
        server = ds.Server(host="127.0.0.1", port=0, time_window=60, max_conn=5, growth_model="constant",
                           randomness_factor=0.0, hold_time=0, params_file=str(params), base_t=100,
                           drain_timeout=5, logs_dir=str(tmp_path / "logs"))
    seen = []

    def probe():
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            sock = server.server_socket
            if sock is not None:
                try:
                    state = _listen_state(sock)
                except OSError:
                    state = None
                if state is not None and state[0] == _TCP_LISTEN:
                    seen.append(state)
                    break
            time.sleep(0.01)
        server.request_shutdown("A4 backlog probe done")

    helper = threading.Thread(target=probe, daemon=True)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            helper.start()
            server.start()
            helper.join(timeout=15)
    finally:
        for s, h in saved.items():
            signal.signal(s, h)
        if server.server_socket is not None:
            server.server_socket.close()
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
        if server._metrics_sampler is not None:
            server._metrics_sampler.close()
        for name in _LOGGER_NAMES:
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)
    assert seen == [(_TCP_LISTEN, 128)]
