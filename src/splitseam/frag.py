"""IPv4 fragment reassembly with per-host overlap policies.

Every byte of a datagram has an owner: the fragment whose data currently sits in that byte.
When a new fragment covers a byte that already has an owner, the policy decides, byte by byte,
whether the new fragment takes it over. Offsets are compared in bytes.

    policy   new fragment takes an owned byte when
    first    never (existing data wins)
    last     always (new data wins)
    bsd      new offset <  owner offset
    linux    new offset <= owner offset
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

POLICIES = ("first", "last", "bsd", "linux")
MAX_DATAGRAM = 65535

DatagramKey = tuple[str, str, int, int]  # src, dst, proto, ident


def takes_over(policy: str, new_offset: int, owner_offset: int) -> bool:
    """True when a fragment at `new_offset` replaces a byte owned at `owner_offset`."""
    if policy == "first":
        return False
    if policy == "last":
        return True
    if policy == "bsd":
        return new_offset < owner_offset
    if policy == "linux":
        return new_offset <= owner_offset
    raise ValueError(f"unknown fragment policy {policy!r}")


@dataclass(frozen=True)
class Fragment:
    src: str
    dst: str
    proto: int
    ident: int
    offset: int  # bytes, multiple of 8
    more: bool
    data: bytes

    @property
    def key(self) -> DatagramKey:
        return (self.src, self.dst, self.proto, self.ident)


@dataclass(frozen=True)
class Datagram:
    """A reassembled IP payload. `ts` is the clock time at which it was released."""

    src: str
    dst: str
    proto: int
    ident: int
    payload: bytes
    ts: float
    fragments: int
    conflicting: bool  # some overlapping fragments carried different bytes


@dataclass(frozen=True)
class Incomplete:
    """A datagram that was dropped before completing."""

    key: DatagramKey
    # timeout | fragment_cap | oversize (one fragment past the byte cap, dropped alone)
    # | datagram_cap | end_of_capture
    reason: str
    fragments: int
    bytes_received: int
    first_seen: float


@dataclass
class FragStats:
    fragments: int = 0
    bad_fragments: int = 0
    datagrams: int = 0
    overlapping_fragments: int = 0
    conflicting_fragments: int = 0
    conflicting_tail: int = 0
    evicted_timeout: int = 0
    evicted_fragment_cap: int = 0
    evicted_oversize: int = 0
    evicted_datagram_cap: int = 0
    unfinished_at_end: int = 0


class _Pending:
    __slots__ = (
        "buf",
        "own",
        "total",
        "count",
        "first_seen",
        "last_seen",
        "complete_since",
        "conflicting",
        "first_fragment",
    )

    def __init__(self, now: float, first_fragment: Fragment) -> None:
        self.buf = bytearray()
        self.own: list[int] = []
        self.total: int | None = None
        self.count = 0
        self.first_seen = now
        self.last_seen = now
        self.complete_since: float | None = None
        self.conflicting = False
        self.first_fragment = first_fragment

    def received(self) -> int:
        return len(self.own) - self.own.count(-1)


@dataclass
class FragmentReassembler:
    """Reassembles IPv4 datagrams under one overlap policy.

    A datagram is released once it is complete and no further fragment for it has arrived for
    `settle` seconds, so overlapping fragments that arrive just after the last hole is filled
    are still applied under the policy instead of starting an orphan datagram. `flush` releases
    everything that is complete regardless of `settle`.
    """

    policy: str
    clock: Callable[[], float]
    timeout: float = 30.0
    settle: float = 1.0
    max_fragments: int = 64
    max_bytes: int = MAX_DATAGRAM
    max_datagrams: int = 1024
    stats: FragStats = field(default_factory=FragStats)
    incomplete: list[Incomplete] = field(default_factory=list)
    _pending: dict[DatagramKey, _Pending] = field(default_factory=dict)
    _next_expiry: float = field(default=float("inf"), repr=False)

    def __post_init__(self) -> None:
        if self.policy not in POLICIES:
            raise ValueError(f"unknown fragment policy {self.policy!r}")

    def add(self, frag: Fragment) -> None:
        now = self.clock()
        self.stats.fragments += 1
        end = frag.offset + len(frag.data)
        if not frag.data or frag.offset % 8 or (frag.more and len(frag.data) % 8):
            self.stats.bad_fragments += 1
            return
        key = frag.key
        if end > self.max_bytes:
            # Only this fragment is dropped: a datagram already being built under the same key
            # stays, so one forged oversize fragment cannot discard a legitimate half-built one.
            self.stats.evicted_oversize += 1
            self.incomplete.append(Incomplete(key, "oversize", 1, len(frag.data), now))
            return
        st = self._pending.get(key)
        if st is None:
            if len(self._pending) >= self.max_datagrams:
                oldest = min(self._pending, key=lambda k: (self._pending[k].first_seen, k))
                self._evict(oldest, "datagram_cap", now)
            st = self._pending[key] = _Pending(now, frag)
            self._next_expiry = min(self._next_expiry, now + self.timeout)
        st.count += 1
        if st.count > self.max_fragments:
            self._evict(key, "fragment_cap", now)
            return
        st.last_seen = now
        if not frag.more:
            if st.total is None:
                st.total = end
            elif st.total != end:
                self.stats.conflicting_tail += 1
        self._write(st, frag)
        if st.complete_since is None and st.total is not None and self._is_complete(st):
            st.complete_since = now

    def _write(self, st: _Pending, frag: Fragment) -> None:
        end = frag.offset + len(frag.data)
        if end > len(st.own):
            grow = end - len(st.own)
            st.own.extend([-1] * grow)
            st.buf.extend(bytes(grow))
        if max(st.own[frag.offset : end]) < 0:
            # No byte of this fragment is owned yet: copy it in one slice.
            st.buf[frag.offset : end] = frag.data
            st.own[frag.offset : end] = [frag.offset] * len(frag.data)
            return
        overlapped = conflicted = False
        policy = self.policy
        for i, byte in enumerate(frag.data):
            pos = frag.offset + i
            owner = st.own[pos]
            if owner < 0:
                st.buf[pos] = byte
                st.own[pos] = frag.offset
                continue
            overlapped = True
            if st.buf[pos] != byte:
                conflicted = True
            if takes_over(policy, frag.offset, owner):
                st.buf[pos] = byte
                st.own[pos] = frag.offset
        if overlapped:
            self.stats.overlapping_fragments += 1
        if conflicted:
            self.stats.conflicting_fragments += 1
            st.conflicting = True

    @staticmethod
    def _is_complete(st: _Pending) -> bool:
        assert st.total is not None
        return len(st.own) >= st.total and -1 not in st.own[: st.total]

    def _evict(self, key: DatagramKey, reason: str, now: float) -> None:
        st = self._pending.pop(key, None)
        counter = {
            "timeout": "evicted_timeout",
            "fragment_cap": "evicted_fragment_cap",
            "oversize": "evicted_oversize",
            "datagram_cap": "evicted_datagram_cap",
        }.get(reason)
        if counter:
            setattr(self.stats, counter, getattr(self.stats, counter) + 1)
        if st is None:
            self.incomplete.append(Incomplete(key, reason, 0, 0, now))
            return
        self.incomplete.append(Incomplete(key, reason, st.count, st.received(), st.first_seen))

    def _emit(self, key: DatagramKey, st: _Pending, now: float) -> Datagram:
        assert st.total is not None
        self.stats.datagrams += 1
        return Datagram(
            src=key[0],
            dst=key[1],
            proto=key[2],
            ident=key[3],
            payload=bytes(st.buf[: st.total]),
            ts=now,
            fragments=st.count,
            conflicting=st.conflicting,
        )

    def expire(self) -> None:
        """Evict incomplete datagrams that have been open for `timeout` seconds or more."""
        now = self.clock()
        if now < self._next_expiry:
            return  # nothing can have reached its timeout yet
        stale = [
            k
            for k, st in self._pending.items()
            if st.complete_since is None and now - st.first_seen >= self.timeout
        ]
        for key in sorted(stale, key=lambda k: (self._pending[k].first_seen, k)):
            self._evict(key, "timeout", now)
        self._next_expiry = min(
            (
                st.first_seen + self.timeout
                for st in self._pending.values()
                if st.complete_since is None
            ),
            default=float("inf"),
        )

    def release(self) -> list[Datagram]:
        """Return complete datagrams that have been quiet for `settle` seconds."""
        now = self.clock()
        ready = [
            k
            for k, st in self._pending.items()
            if st.complete_since is not None and now - st.last_seen >= self.settle
        ]
        out = []
        for key in sorted(ready, key=lambda k: (self._pending[k].complete_since, k)):
            out.append(self._emit(key, self._pending.pop(key), now))
        return out

    def poll(self) -> list[Datagram]:
        self.expire()
        return self.release()

    def flush(self) -> list[Datagram]:
        """Release every complete datagram and report the rest as unfinished."""
        now = self.clock()
        out = []
        for key in sorted(self._pending, key=lambda k: (self._pending[k].first_seen, k)):
            st = self._pending[key]
            if st.complete_since is not None:
                out.append(self._emit(key, st, now))
            else:
                self.stats.unfinished_at_end += 1
                self.incomplete.append(
                    Incomplete(key, "end_of_capture", st.count, st.received(), st.first_seen)
                )
        self._pending.clear()
        return out
