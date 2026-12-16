"""Campaign fixes, stage 6 (F-02): the servers read a split-protocol line through a buffered
per-connection reader (src/dos/split_framing.FramedReader) instead of one byte per recv, with the
bytes read past the line handed to the next read (the inline proof read). The framing rules and
messages are read_framed_line's, checked side by side on the same byte streams; partial reads,
fragmentation, EOF, the cap, the timeout and the leftover hand-off are tested on socket pairs."""

import inspect
import pathlib
import random
import socket
import sys
import threading
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.dos import detection_server as ds  # noqa: E402
from src.dos import split_framing as sf  # noqa: E402
from src.pow import server as ps  # noqa: E402

MAX = sf.MAX_LINE


def feed(chunks, *, close=True, gap=0.0):
    """A socket pair whose writer sends ``chunks`` (optionally ``gap`` s apart) then closes."""
    a, b = socket.socketpair()

    def write():
        for c in chunks:
            b.sendall(c)
            if gap:
                time.sleep(gap)
        if close:
            b.shutdown(socket.SHUT_WR)
    t = threading.Thread(target=write, daemon=True)
    t.start()
    return a, b, t


def outcome(fn):
    try:
        return ("ok", fn())
    except sf.FramingError as e:
        return ("error", str(e))


STREAMS = {
    "phase-a": [b"A\n"],
    "phase-b": [b"B" + b"x" * 1100 + b"\n"],
    "empty-line": [b"\n"],
    "eof-at-once": [],
    "eof-mid-line": [b"B123"],
    "cap-minus-one": [b"y" * (MAX - 1) + b"\n"],
    "cap-without-newline": [b"y" * MAX],
    "newline-past-cap": [b"y" * MAX + b"\n"],
    "long-stream": [b"z" * (3 * MAX)],
    "two-lines": [b"A\nB1\n"],
    "binary": [bytes(range(256)).replace(b"\n", b"") + b"\n"],
}


@pytest.mark.parametrize("name", sorted(STREAMS))
def test_the_reader_frames_as_read_framed_line(name):
    """The same byte stream gives the same line or the same FramingError message."""
    a1, b1, t1 = feed(STREAMS[name])
    a2, b2, t2 = feed(STREAMS[name])
    try:
        old = outcome(lambda: sf.read_framed_line(a1, MAX, 2.0))
        new = outcome(lambda: sf.FramedReader(a2).read_line(MAX, 2.0))
        assert new == old
    finally:
        for s in (a1, b1, a2, b2):
            s.close()


@pytest.mark.parametrize("seed", range(5))
def test_a_fragmented_line_is_reassembled(seed):
    """A Phase B line sent in random fragments with gaps arrives whole; the reader needs at most
    one recv per fragment (plus the EOF-free return)."""
    rng = random.Random(seed)
    line = b"B" + bytes(rng.choice(b"0123456789abcdef|,") for _ in range(1500))
    data, chunks = line + b"\n", []
    i = 0
    while i < len(data):
        n = rng.randint(1, 97)
        chunks.append(data[i:i + n])
        i += n
    a, b, t = feed(chunks, gap=0.001)
    try:
        r = sf.FramedReader(a)
        assert r.read_line(MAX, 5.0) == line
        assert 1 <= r.recv_calls <= len(chunks)
    finally:
        a.close(), b.close()


def test_one_recv_for_a_line_that_arrives_in_one_segment():
    """F-02: a 1,100-byte Phase B line costs one recv, not 1,101."""
    a, b, t = feed([b"B" + b"7" * 1100 + b"\n"])
    t.join()
    try:
        r = sf.FramedReader(a)
        assert len(r.read_line(MAX, 2.0)) == 1101 and r.recv_calls == 1
    finally:
        a.close(), b.close()


def test_the_leftover_goes_to_the_next_read_first():
    a, b, t = feed([b"A\nPROOF-BYTES"], close=False)
    t.join()
    try:
        r = sf.FramedReader(a)
        assert r.read_line(MAX, 2.0) == b"A"
        assert r.leftover == b"PROOF-BYTES"
        calls = r.recv_calls
        assert r.recv(5) == b"PROOF" and r.recv(100) == b"-BYTES"
        assert r.recv_calls == calls and r.leftover == b""
        b.sendall(b"more")
        assert r.recv(100) == b"more" and r.recv_calls == calls + 1
    finally:
        a.close(), b.close()


def test_two_lines_in_one_segment_are_two_reads():
    a, b, t = feed([b"A\nB1|2,3\n"])
    t.join()
    try:
        r = sf.FramedReader(a)
        assert (r.read_line(MAX, 2.0), r.read_line(MAX, 2.0)) == (b"A", b"B1|2,3")
        assert r.recv_calls == 1
        with pytest.raises(sf.FramingError, match="EOF before newline"):
            r.read_line(MAX, 2.0)
    finally:
        a.close(), b.close()


def test_the_buffer_never_holds_more_than_the_cap():
    a, b, t = feed([b"q" * (5 * MAX)], close=False)
    t.join()
    try:
        r = sf.FramedReader(a)
        with pytest.raises(sf.FramingError, match=f"line exceeds {MAX} bytes"):
            r.read_line(MAX, 2.0)
        assert len(r.leftover) == MAX                 # the rest stays in the socket
        a.setblocking(False)
        assert len(a.recv(10 * MAX)) == 4 * MAX
    finally:
        a.close(), b.close()


def test_a_silent_peer_times_out():
    a, b = socket.socketpair()
    try:
        with pytest.raises(sf.FramingError, match="read timeout"):
            sf.FramedReader(a).read_line(MAX, 0.1)
    finally:
        a.close(), b.close()


def test_a_closed_socket_fails_as_read_framed_line_fails():
    """With a timeout, settimeout itself raises OSError on a closed socket, in both readers;
    without one, the recv's OSError is a FramingError 'socket error'."""
    a, b = socket.socketpair()
    a.close()
    b.close()
    with pytest.raises(OSError):
        sf.read_framed_line(a, MAX, 0.1)
    with pytest.raises(OSError):
        sf.FramedReader(a).read_line(MAX, 0.1)
    assert outcome(lambda: sf.FramedReader(a).read_line(MAX))[0] == "error"
    assert outcome(lambda: sf.read_framed_line(a, MAX)) == \
        outcome(lambda: sf.FramedReader(a).read_line(MAX))


def test_recv_without_leftover_is_one_plain_recv():
    class Sock:
        def __init__(self):
            self.calls = []

        def recv(self, n):
            self.calls.append(n)
            return b"x" * min(n, 3)
    s = Sock()
    r = sf.FramedReader(s)
    assert r.recv(8192) == b"xxx" and s.calls == [8192]


def test_the_three_server_sites_read_through_the_connections_reader():
    """detection_server's split handler and inline proof read, and the PoW split handler."""
    for cls in (ds.ClientHandler, ds.SplitHandler, ps.PoWSplitHandler):
        assert "self.reader = FramedReader(conn)" in inspect.getsource(cls.__init__), cls
    assert "self.reader.read_line(MAX_LINE, self.server.split_read_timeout)" in \
        inspect.getsource(ds.SplitHandler.handle)
    assert "self.reader.read_line(MAX_LINE, self.server.split_read_timeout)" in \
        inspect.getsource(ps.PoWSplitHandler.handle)
    proof = inspect.getsource(ds.ClientHandler._perform_vdf_challenge)
    assert "self.reader.recv(recv_size)" in proof and "self.conn.recv(" not in proof
    for mod in (ds, ps):
        assert "read_framed_line(self.conn" not in inspect.getsource(mod)
