"""TCP stream reassembly, one direction at a time.

Positions are offsets from the first data byte (ISN + 1 when a SYN was seen, otherwise the
sequence number of the first data segment seen). Sequence arithmetic is modulo 2**32: a position
more than 2**31 behind the start is treated as lying before it. Without a SYN the origin is only
provisional: a later segment with a lower sequence number moves it back (the buffer is shifted)
as long as the stream still fits the memory cap, so a reordered mid-stream pickup keeps every
byte; with a SYN the origin is fixed and earlier data is trimmed or dropped as `before_start`.
Overlap policies are per byte:

    first   a byte that already has data keeps it
    last    a byte that already has data is replaced by the newer segment

The policy applies to every retained byte, including bytes already contiguous, because the
sensor inspects the finished stream rather than a live socket buffer.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from splitseam.decode import TCP

POLICIES = ("first", "last")
MASK = 0xFFFFFFFF
HALF = 1 << 31
DEFAULT_MAX_BYTES = 1 << 20

FlowKey = tuple[str, int, str, int]  # src, sport, dst, dport


@dataclass
class StreamStats:
    segments: int = 0
    retransmissions: int = 0  # segment entirely covered by identical bytes
    overlaps: int = 0  # segment partly covering existing bytes
    overlap_conflicts: int = 0  # overlap where the bytes differ
    before_start: int = 0  # data wholly before the stream start
    capped: int = 0  # data dropped or truncated by the memory cap
    after_reset: int = 0
    late_syn: int = 0


class DirectionStream:
    def __init__(self, policy: str = "first", max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        if policy not in POLICIES:
            raise ValueError(f"unknown TCP policy {policy!r}")
        self.policy = policy
        self.max_bytes = max_bytes
        self.base: int | None = None
        self.syn_seen = False
        self.fin_offset: int | None = None
        self.reset = False
        self.high = 0
        self.stats = StreamStats()
        self._buf = bytearray()
        self._mask = bytearray()

    def add(
        self, seq: int, payload: bytes, *, syn: bool = False, fin: bool = False, rst: bool = False
    ) -> None:
        self.stats.segments += 1
        if self.reset:
            self.stats.after_reset += 1
            return
        if syn:
            if self.base is None:
                self.base = (seq + 1) & MASK
                self.syn_seen = True
            elif not self.syn_seen or self.base != (seq + 1) & MASK:
                self.stats.late_syn += 1
        start = (seq + 1) & MASK if syn else seq
        if self.base is None:
            if not payload and not fin:
                if rst:
                    self.reset = True
                return
            self.base = start
        rel = (start - self.base) & MASK
        if rel >= HALF:
            rel -= 1 << 32
        if rel < 0 and not self.syn_seen and payload and self.high - rel <= self.max_bytes:
            self._move_origin(-rel)
            self.base = start
            rel = 0
        if fin and self.fin_offset is None and rel + len(payload) >= 0:
            self.fin_offset = rel + len(payload)
        if payload:
            self._store(rel, payload)
        if rst:
            self.reset = True

    def _move_origin(self, shift: int) -> None:
        """Make room for `shift` bytes in front of the first byte seen."""
        self._buf[:0] = bytes(shift)
        self._mask[:0] = bytes(shift)
        self.high += shift
        if self.fin_offset is not None:
            self.fin_offset += shift

    def _store(self, rel: int, payload: bytes) -> None:
        if rel < 0:
            if -rel >= len(payload):
                self.stats.before_start += 1
                return
            payload = payload[-rel:]
            rel = 0
        if rel >= self.max_bytes:
            self.stats.capped += 1
            return
        if rel + len(payload) > self.max_bytes:
            payload = payload[: self.max_bytes - rel]
            self.stats.capped += 1
        n = len(payload)
        end = rel + n
        if end > len(self._buf):
            grow = end - len(self._buf)
            self._buf.extend(bytes(grow))
            self._mask.extend(bytes(grow))
        filled = self._mask.count(1, rel, end)
        last = self.policy == "last"
        conflict = False
        for i, byte in enumerate(payload):
            pos = rel + i
            if self._mask[pos]:
                if self._buf[pos] != byte:
                    conflict = True
                    if last:
                        self._buf[pos] = byte
            else:
                self._buf[pos] = byte
                self._mask[pos] = 1
        if conflict:
            self.stats.overlaps += 1
            self.stats.overlap_conflicts += 1
        elif filled == n:
            self.stats.retransmissions += 1
        elif filled:
            self.stats.overlaps += 1
        self.high = max(self.high, end)

    def contiguous(self) -> int:
        hole = self._mask.find(0)
        return len(self._mask) if hole < 0 else hole

    def data(self) -> bytes:
        """The contiguous prefix of the stream. Bytes after the first gap are not delivered."""
        return bytes(self._buf[: self.contiguous()])

    def gaps(self) -> list[tuple[int, int]]:
        """Missing byte ranges `[start, end)` below the highest byte seen or the FIN position."""
        limit = self.high
        if self.fin_offset is not None:
            limit = max(limit, self.fin_offset)
        out = []
        pos = 0
        while pos < limit:
            if pos < len(self._mask) and self._mask[pos]:
                pos += 1
                continue
            start = pos
            while pos < limit and not (pos < len(self._mask) and self._mask[pos]):
                pos += 1
            out.append((start, pos))
        return out

    @property
    def state(self) -> str:
        if self.reset:
            return "reset"
        if self.fin_offset is not None and self.contiguous() >= self.fin_offset:
            return "closed"
        return "open"


@dataclass
class FlowStream:
    key: FlowKey
    stream: DirectionStream
    first_ts: float
    last_ts: float
    connection: int = 0  # 0 for the first connection on this 4-tuple, then 1, 2, ...


@dataclass
class StreamTable:
    """Directional TCP streams keyed by (src, sport, dst, dport).

    A SYN starts a new connection on a tuple whose stream is reset or closed, or has carried
    no data yet and has a different ISN (port reuse). A SYN inside an open stream that already
    has data is ignored and counted as `late_syn`: a real target does not restart the
    connection, and splitting it would hide a pattern that spans the SYN. Earlier connections
    are kept in `retired` and inspected like any other; `flows` holds the newest per tuple.

    `policy_for(dst)` returns the policy of the receiving host, or None to ignore its traffic.
    """

    policy_for: Callable[[str], str | None]
    max_bytes: int = DEFAULT_MAX_BYTES
    ignored_segments: int = 0
    flows: dict[FlowKey, FlowStream] = field(default_factory=dict)
    retired: list[FlowStream] = field(default_factory=list)

    def feed(self, ts: float, src: str, dst: str, seg: TCP) -> None:
        policy = self.policy_for(dst)
        if policy is None:
            self.ignored_segments += 1
            return
        key = (src, seg.sport, dst, seg.dport)
        flow = self.flows.get(key)
        if flow is not None and self._starts_new_connection(flow.stream, seg):
            self.retired.append(flow)
            flow = None
        if flow is None:
            index = sum(1 for f in self.retired if f.key == key)
            flow = self.flows[key] = FlowStream(
                key, DirectionStream(policy, self.max_bytes), ts, ts, index
            )
        flow.last_ts = ts
        flow.stream.add(seg.seq, seg.payload, syn=seg.syn, fin=seg.fin, rst=seg.rst)

    @staticmethod
    def _starts_new_connection(stream: DirectionStream, seg: TCP) -> bool:
        if not seg.syn or seg.rst:
            return False
        if stream.reset or stream.state == "closed":
            return True
        if stream.high or stream.fin_offset is not None:
            return False  # a live target ignores a SYN inside an open connection
        return stream.base != (seg.seq + 1) & MASK  # same ISN is a SYN retransmission

    def ordered(self) -> list[FlowStream]:
        """Every connection seen, by tuple then in order of appearance."""
        everything = [*self.retired, *self.flows.values()]
        return sorted(everything, key=lambda f: (f.key, f.connection))

    @property
    def reused(self) -> int:
        """Connections that began on an already used tuple."""
        return len(self.retired)

    def total(self, counter: str) -> int:
        return sum(getattr(f.stream.stats, counter) for f in self.ordered())
