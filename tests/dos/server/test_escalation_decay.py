"""
Tests for per-source escalation state: it must survive a source being
successfully throttled, decay on a timer rather than on a single well-behaved
request, and stay bounded.

The bug these cover: escalation state used to be garbage-collected on the same
tick as the rate-window bookkeeping, so a source that the VDF had successfully
slowed below the rate limit looked idle, lost its escalation, and restarted the
growth curve from the bottom.
"""

import time
from unittest.mock import Mock

import pytest

from src.dos.constants import SELECTOR_MODE_STATELESS
from src.dos.detection_server import ConnectionState


def _make_state(**kwargs):
    kwargs.setdefault("selector_mode", SELECTOR_MODE_STATELESS)
    return ConnectionState(kwargs.pop("time_window", 5),
                           kwargs.pop("max_conn_per_ip", 1),
                           Mock(spec=[]), **kwargs)


def _request(cs, ip="10.0.0.1"):
    """One full request cycle: check_rate plus the paired handler release."""
    result = cs.check_rate(ip)
    cs.note_handler_finished(ip)
    return result


class TestEscalationSurvivesThrottling:

    def test_escalation_grows_only_on_flagged_requests(self):
        cs = _make_state(max_conn_per_ip=1)
        # First request is within the limit.
        _, needs, _, _, esc = _request(cs)
        assert (needs, esc) == (False, 0)
        # Second within the window is over it.
        _, needs, _, _, esc = _request(cs)
        assert (needs, esc) == (True, 1)
        _, needs, _, _, esc = _request(cs)
        assert (needs, esc) == (True, 2)

    def test_below_threshold_request_does_not_reset_escalation(self):
        """The regression itself: dropping below the rate limit must not wipe
        the escalation index."""
        cs = _make_state(time_window=5, max_conn_per_ip=1)
        _request(cs)
        _request(cs)
        _request(cs)
        assert cs.get_escalation("10.0.0.1") == 2

        # Simulate the source being throttled: its only in-window arrival ages out.
        cs._connection_tracker["10.0.0.1"] = []
        _, needs, _, count, esc = _request(cs)
        assert count == 1                      # looks well-behaved now
        assert needs is False                  # non-sticky default: unflagged
        assert esc == 2                        # but escalation is intact
        assert cs.get_escalation("10.0.0.1") == 2

    def test_gc_tick_does_not_delete_escalation_of_recent_source(self):
        cs = _make_state(decay_interval=30, escalation_ttl=300)
        _request(cs)
        _request(cs)
        assert cs.get_escalation("10.0.0.1") == 1

        # Run one decay/GC pass with no elapsed time: nothing may be dropped.
        cs._decay_once()
        assert cs.get_escalation("10.0.0.1") == 1
        assert "10.0.0.1" in cs._last_seen

    def test_live_handler_blocks_decay(self):
        """A source mid-VDF is not idle, however long it stays silent."""
        cs = _make_state(decay_interval=1, escalation_ttl=300)
        cs.check_rate("10.0.0.1")     # deliberately unpaired: handler still live
        cs.check_rate("10.0.0.1")
        assert cs.get_escalation("10.0.0.1") == 1

        cs._last_seen["10.0.0.1"] = time.time() - 600
        cs._decay_once()
        assert cs.get_escalation("10.0.0.1") == 1
        assert "10.0.0.1" in cs._escalation


class TestDecay:

    def test_escalation_halves_per_interval(self):
        cs = _make_state(decay_interval=10, escalation_ttl=300)
        cs._escalation["10.0.0.1"] = 32.0
        cs._flagged_ips.add("10.0.0.1")
        cs._last_seen["10.0.0.1"] = time.time() - 100

        for expected in (16, 8, 4, 2, 1):
            cs._decay_once()
            assert cs.get_escalation("10.0.0.1") == expected

        # Below 1 the index no longer represents an offence.
        cs._decay_once()
        assert cs.get_escalation("10.0.0.1") == 0
        assert "10.0.0.1" not in cs._flagged_ips

    def test_no_decay_before_a_full_interval_of_silence(self):
        cs = _make_state(decay_interval=30)
        cs._escalation["10.0.0.1"] = 8.0
        cs._last_seen["10.0.0.1"] = time.time()   # just seen
        cs._decay_once()
        assert cs.get_escalation("10.0.0.1") == 8


class TestGarbageCollection:

    def test_source_kept_until_ttl_expires(self):
        cs = _make_state(decay_interval=10, escalation_ttl=300)
        _request(cs)
        cs._escalation["10.0.0.1"] = 0.0
        cs._last_seen["10.0.0.1"] = time.time() - 100   # decayed but inside TTL
        cs._decay_once()
        assert "10.0.0.1" in cs._last_seen

    def test_source_forgotten_after_ttl(self):
        cs = _make_state(decay_interval=10, escalation_ttl=300)
        _request(cs)
        cs._escalation["10.0.0.1"] = 0.0
        cs._last_seen["10.0.0.1"] = time.time() - 400
        cs._decay_once()
        assert "10.0.0.1" not in cs._last_seen
        assert "10.0.0.1" not in cs._ip_connection_counter

    def test_leaked_live_handler_cannot_pin_a_source_forever(self):
        cs = _make_state(decay_interval=10, escalation_ttl=300)
        cs.check_rate("10.0.0.1")                       # never released
        cs._last_seen["10.0.0.1"] = time.time() - 10 * 300 - 1
        cs._decay_once()
        assert "10.0.0.1" not in cs._last_seen


class TestBoundedState:

    def test_eviction_prefers_least_escalated_and_spares_live_handlers(self):
        cs = _make_state(max_tracked_sources=2)
        now = time.time()
        for ip, esc in (("a", 0.0), ("b", 5.0), ("c", 1.0)):
            cs._escalation[ip] = esc
            cs._last_seen[ip] = now
        cs._live_handlers["a"] = 1        # mid-computation, must not be evicted

        cs._enforce_source_budget()
        assert "a" in cs._escalation      # spared despite lowest escalation
        assert "c" not in cs._escalation  # least escalated evictable source
        assert "b" in cs._escalation

    def test_budget_enforced_on_the_request_path(self):
        cs = _make_state(max_tracked_sources=2)
        for i in range(20):
            _request(cs, f"10.0.0.{i}")
        assert len(cs._last_seen) <= 3    # budget plus the 10% slack margin


class TestStickyFlag:

    def test_off_by_default_unflags_on_good_behaviour(self):
        cs = _make_state(max_conn_per_ip=1, sticky_flag=False)
        _request(cs)
        _request(cs)
        assert "10.0.0.1" in cs._flagged_ips

        cs._connection_tracker["10.0.0.1"] = []
        _, needs, _, _, _ = _request(cs)
        assert needs is False
        assert "10.0.0.1" not in cs._flagged_ips

    def test_sticky_keeps_challenging_a_throttled_source(self):
        cs = _make_state(max_conn_per_ip=1, sticky_flag=True)
        _request(cs)
        _request(cs)
        assert "10.0.0.1" in cs._flagged_ips

        cs._connection_tracker["10.0.0.1"] = []
        _, needs, _, count, esc = _request(cs)
        assert count == 1
        assert needs is True          # still challenged, at its decayed difficulty
        assert esc == 1

    def test_sticky_source_is_released_by_decay(self):
        cs = _make_state(max_conn_per_ip=1, sticky_flag=True, decay_interval=10)
        _request(cs)
        _request(cs)
        cs._last_seen["10.0.0.1"] = time.time() - 100
        cs._decay_once()
        assert "10.0.0.1" not in cs._flagged_ips

        cs._connection_tracker["10.0.0.1"] = []
        _, needs, _, _, _ = _request(cs)
        assert needs is False
