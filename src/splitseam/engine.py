"""The reassembly pipeline and the scan, matrix and reassemble operations built on it."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from splitseam.decode import (
    PROTO_TCP,
    PROTO_UDP,
    DecodeError,
    IPv4,
    decode_ipv4,
    decode_tcp,
    decode_udp,
    link_payload,
)
from splitseam.frag import Datagram, Fragment, FragmentReassembler, FragStats, Incomplete
from splitseam.match import Matcher
from splitseam.pcap import PcapFile, read_pcap
from splitseam.stream import StreamTable
from splitseam.targets import TargetMap

COLUMNS: tuple[tuple[str, str], ...] = (
    ("frag", "first"),
    ("frag", "last"),
    ("frag", "bsd"),
    ("frag", "linux"),
    ("tcp", "first"),
    ("tcp", "last"),
)


def column_label(layer: str, policy: str) -> str:
    return f"{layer}:{policy}"


@dataclass(frozen=True)
class UdpEvent:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes
    policy: str | None  # fragment policy when the datagram was reassembled


@dataclass
class PipelineStats:
    packets: int = 0
    decoded: int = 0
    skipped_checksum: int = 0
    skipped_truncated: int = 0
    skipped_non_ipv4: int = 0
    skipped_other: int = 0
    fragments_ignored: int = 0
    bad_l4: int = 0
    other_protocol: int = 0


@dataclass(frozen=True)
class Alert:
    sid: int
    msg: str
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    offset: int
    policy: str | None  # overlap policy in force for the target

    @property
    def sort_key(self) -> tuple:
        return (self.sid, self.proto, self.src, self.sport, self.dst, self.dport, self.offset)


class Pipeline:
    """Feeds decoded packets through fragment and stream reassembly under a target map."""

    def __init__(
        self,
        targets: TargetMap,
        *,
        frag_timeout: float = 30.0,
        settle: float = 1.0,
        max_fragments: int = 64,
        max_stream_bytes: int = 1 << 20,
    ) -> None:
        self.targets = targets
        self.stats = PipelineStats()
        self.udp: list[UdpEvent] = []
        self.streams = StreamTable(lambda dst: targets.lookup(dst).tcp, max_stream_bytes)
        self._now = 0.0
        self._frag_opts = (frag_timeout, settle, max_fragments)
        self._reassemblers: dict[str, FragmentReassembler] = {}

    def _reassembler(self, policy: str) -> FragmentReassembler:
        if policy not in self._reassemblers:
            timeout, settle, max_fragments = self._frag_opts
            self._reassemblers[policy] = FragmentReassembler(
                policy,
                clock=lambda: self._now,
                timeout=timeout,
                settle=settle,
                max_fragments=max_fragments,
            )
        return self._reassemblers[policy]

    def feed_pcap(self, pcap: PcapFile) -> None:
        for record in pcap.records:
            self._now = pcap.timestamp(record)
            self.stats.packets += 1
            try:
                ip = decode_ipv4(link_payload(record.data, pcap.linktype))
            except DecodeError as exc:
                self._count_skip(exc.reason)
                continue
            self.stats.decoded += 1
            self._poll()
            self._dispatch(ip)
            self._poll()

    def _count_skip(self, reason: str) -> None:
        if reason == "checksum":
            self.stats.skipped_checksum += 1
        elif reason == "truncated":
            self.stats.skipped_truncated += 1
        elif reason == "not_ipv4":
            self.stats.skipped_non_ipv4 += 1
        else:
            self.stats.skipped_other += 1

    def _dispatch(self, ip: IPv4) -> None:
        if not ip.is_fragment:
            self._l4(self._now, ip.src, ip.dst, ip.proto, ip.payload, None)
            return
        policy = self.targets.lookup(ip.dst).fragments
        if policy is None:
            self.stats.fragments_ignored += 1
            return
        self._reassembler(policy).add(
            Fragment(
                ip.src, ip.dst, ip.proto, ip.ident, ip.frag_offset, ip.more_fragments, ip.payload
            )
        )

    def _poll(self) -> None:
        for policy, reassembler in self._reassemblers.items():
            for datagram in reassembler.poll():
                self._deliver(datagram, policy)

    def _deliver(self, datagram: Datagram, policy: str) -> None:
        self._l4(datagram.ts, datagram.src, datagram.dst, datagram.proto, datagram.payload, policy)

    def _l4(
        self, ts: float, src: str, dst: str, proto: int, payload: bytes, policy: str | None
    ) -> None:
        try:
            if proto == PROTO_UDP:
                udp = decode_udp(payload)
                self.udp.append(UdpEvent(ts, src, udp.sport, dst, udp.dport, udp.payload, policy))
            elif proto == PROTO_TCP:
                self.streams.feed(ts, src, dst, decode_tcp(payload))
            else:
                self.stats.other_protocol += 1
        except DecodeError:
            self.stats.bad_l4 += 1

    def finish(self) -> None:
        for policy, reassembler in self._reassemblers.items():
            for datagram in reassembler.flush():
                self._deliver(datagram, policy)

    @property
    def frag_stats(self) -> dict[str, FragStats]:
        return {p: r.stats for p, r in sorted(self._reassemblers.items())}

    @property
    def incomplete(self) -> list[Incomplete]:
        out: list[Incomplete] = []
        for _, reassembler in sorted(self._reassemblers.items()):
            out.extend(reassembler.incomplete)
        return out


@dataclass
class ScanResult:
    alerts: list[Alert] = field(default_factory=list)
    stats: PipelineStats = field(default_factory=PipelineStats)
    frag_stats: dict[str, FragStats] = field(default_factory=dict)
    incomplete: list[Incomplete] = field(default_factory=list)
    flows: int = 0
    gap_flows: int = 0
    reused_tuples: int = 0  # connections that began on a 4-tuple already seen
    after_reset: int = 0  # segments that arrived after a RST, not inspected
    late_syn: int = 0  # SYNs seen after data on an open stream


def scan_pcap(pcap: PcapFile, matcher: Matcher, targets: TargetMap, **options) -> ScanResult:
    pipe = Pipeline(targets, **options)
    pipe.feed_pcap(pcap)
    pipe.finish()
    alerts: list[Alert] = []
    for ev in pipe.udp:
        for hit in matcher.scan(ev.payload, "udp", ev.src, ev.sport, ev.dst, ev.dport):
            alerts.append(
                Alert(
                    hit.rule.sid, hit.rule.msg, "udp", ev.src, ev.sport, ev.dst, ev.dport,
                    hit.offset, ev.policy,
                )
            )  # fmt: skip
    gap_flows = 0
    for flow in pipe.streams.ordered():
        src, sport, dst, dport = flow.key
        if flow.stream.gaps():
            gap_flows += 1
        for hit in matcher.scan(flow.stream.data(), "tcp", src, sport, dst, dport):
            alerts.append(
                Alert(
                    hit.rule.sid, hit.rule.msg, "tcp", src, sport, dst, dport,
                    hit.offset, flow.stream.policy,
                )
            )  # fmt: skip
    alerts.sort(key=lambda a: a.sort_key)
    return ScanResult(
        alerts=alerts,
        stats=pipe.stats,
        frag_stats=pipe.frag_stats,
        incomplete=pipe.incomplete,
        flows=len(pipe.streams.ordered()),
        gap_flows=gap_flows,
        reused_tuples=pipe.streams.reused,
        after_reset=pipe.streams.total("after_reset"),
        late_syn=pipe.streams.total("late_syn"),
    )


def matrix_targets(layer: str, policy: str) -> TargetMap:
    """A global target map that enables one policy on one layer and switches the other off."""
    if layer == "frag":
        return TargetMap.uniform(fragments=policy, tcp=None)
    return TargetMap.uniform(fragments=None, tcp=policy)


def matrix(paths: Iterable[str | Path], matcher: Matcher) -> dict[str, dict[str, list[int]]]:
    """Alerting sids per capture per policy column.

    Rows are keyed by file stem. When two captures share a stem (same name in different
    directories) both are keyed by their full path instead, so no row overwrites another.
    """
    out: dict[str, dict[str, list[int]]] = {}
    ordered = sorted(Path(p) for p in paths)
    stems = [p.stem for p in ordered]
    for path in ordered:
        pcap = read_pcap(path)
        row: dict[str, list[int]] = {}
        for layer, policy in COLUMNS:
            result = scan_pcap(pcap, matcher, matrix_targets(layer, policy))
            row[column_label(layer, policy)] = sorted({a.sid for a in result.alerts})
        out[str(path) if stems.count(path.stem) > 1 else path.stem] = row
    return out
