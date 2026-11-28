"""Seeded fixture writer: pcaps with planted evasions and the ground truth for them.

Every capture is a pure function of (scenario, seed): timestamps, ports, ISNs, IP ids and filler
text come from `random.Random` instances seeded from those two values, so regenerating the set
produces byte-identical files.

Planted attacks put a signature string where it is visible under exactly one reassembly policy:

* Fragment attacks use the layout below (8-byte blocks, arrival order Fa, Fb, Fc, Fe). The UDP
  header is block a; blocks 1-2 hold the contested bytes and differ under all four policies.

      Fa offset 1: b1 c1      Fb offset 0: a2 b2      Fc offset 2: c3 d3 (last)
      Fe offset 1: b5 c5

      first -> a2 b1 c1 d3    last -> a2 b5 c5 d3    bsd -> a2 b2 c1 d3    linux -> a2 b2 c5 d3

* TCP attacks send the request head, then the tail (leaving a gap), then two overlapping
  segments for the middle: the first-arrived X and the later Y. A `first` sensor reads X and a
  `last` sensor reads Y.
"""

from __future__ import annotations

import json
import random
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from splitseam.decode import ACK, FIN, PSH, SYN, internet_checksum
from splitseam.pcap import LINKTYPE_ETHERNET, PcapFile, Record, dumps

SID_FRAG_PHF = 1000001
SID_TCP_PHF = 1000002
SID_TCP_SHELLCODE = 1000003

T0 = 1_767_225_600  # 2026-01-01T00:00:00Z
CLIENT = "10.0.0.5"
UDP_PORT = 9000
PHF = b"/cgi-bin/phf"
SHELLCODE = bytes.fromhex("90909090eb1f5e89")
MASK32 = 0xFFFFFFFF


def aton(ip: str) -> bytes:
    return bytes(int(part) for part in ip.split("."))


def ipv4_packet(
    src: str,
    dst: str,
    proto: int,
    payload: bytes,
    ident: int,
    *,
    more: bool = False,
    offset: int = 0,
    ttl: int = 64,
) -> bytes:
    """Build an IPv4 packet with a valid header checksum. `offset` is in bytes."""
    flags_frag = (0x2000 if more else 0) | (offset // 8)
    header = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, flags_frag, ttl, proto, 0,
        aton(src), aton(dst),
    )  # fmt: skip
    checksum = internet_checksum(header)
    return header[:10] + struct.pack(">H", checksum) + header[12:] + payload


def tcp_segment(
    src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes
) -> bytes:
    header = struct.pack(
        ">HHIIBBHHH", sport, dport, seq & MASK32, ack & MASK32, 5 << 4, flags, 64240, 0, 0
    )
    pseudo = aton(src) + aton(dst) + struct.pack(">BBH", 0, 6, len(header) + len(payload))
    checksum = internet_checksum(pseudo + header + payload)
    return header[:16] + struct.pack(">H", checksum) + header[18:] + payload


def udp_datagram(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack(">HHHH", sport, dport, length, 0)
    pseudo = aton(src) + aton(dst) + struct.pack(">BBH", 0, 17, length)
    checksum = internet_checksum(pseudo + header + payload) or 0xFFFF
    return header[:6] + struct.pack(">H", checksum) + payload


class Wire:
    """Collects frames with deterministic timestamps."""

    def __init__(self, t0: int, vlan: int | None = None) -> None:
        self.t0 = t0
        self.vlan = vlan
        self.elapsed_us = 0
        self.records: list[Record] = []

    def emit(self, ip_packet: bytes, gap_us: int = 1000) -> None:
        self.elapsed_us += gap_us
        sec, usec = divmod(self.t0 * 1_000_000 + self.elapsed_us, 1_000_000)
        dst_mac = b"\x02\x00" + ip_packet[16:20]
        src_mac = b"\x02\x00" + ip_packet[12:16]
        if self.vlan is None:
            link = dst_mac + src_mac + b"\x08\x00"
        else:
            link = dst_mac + src_mac + struct.pack(">HHH", 0x8100, self.vlan, 0x0800)
        frame = link + ip_packet
        self.records.append(Record(sec, usec, len(frame), frame))

    def pcap(self) -> PcapFile:
        return PcapFile(records=self.records, linktype=LINKTYPE_ETHERNET)


class Session:
    """One TCP connection; segments are placed by stream offset so tests control the order."""

    def __init__(
        self, wire: Wire, client: str, cport: int, server: str, sport: int, c_isn: int, s_isn: int
    ) -> None:
        self.wire, self.client, self.cport = wire, client, cport
        self.server, self.sport = server, sport
        self.c_isn, self.s_isn = c_isn, s_isn
        self.c_sent = 0
        self.s_sent = 0
        self._ident = 0x1000

    def _ip(self, src: str, dst: str, segment: bytes) -> bytes:
        self._ident = (self._ident + 1) & 0xFFFF
        return ipv4_packet(src, dst, 6, segment, self._ident)

    def _client(self, seq: int, ack: int, flags: int, data: bytes, gap_us: int = 1000) -> None:
        seg = tcp_segment(self.client, self.server, self.cport, self.sport, seq, ack, flags, data)
        self.wire.emit(self._ip(self.client, self.server, seg), gap_us)

    def _server(self, seq: int, ack: int, flags: int, data: bytes, gap_us: int = 1000) -> None:
        seg = tcp_segment(self.server, self.client, self.sport, self.cport, seq, ack, flags, data)
        self.wire.emit(self._ip(self.server, self.client, seg), gap_us)

    def handshake(self) -> None:
        self._client(self.c_isn, 0, SYN, b"")
        self._server(self.s_isn, self.c_isn + 1, SYN | ACK, b"")
        self._client(self.c_isn + 1, self.s_isn + 1, ACK, b"")

    def c_seg(self, offset: int, data: bytes, gap_us: int = 1000) -> None:
        self.c_sent = max(self.c_sent, offset + len(data))
        ack = self.s_isn + 1 + self.s_sent
        self._client(self.c_isn + 1 + offset, ack, ACK | PSH, data, gap_us)

    def s_seg(self, offset: int, data: bytes, gap_us: int = 1000) -> None:
        self.s_sent = max(self.s_sent, offset + len(data))
        ack = self.c_isn + 1 + self.c_sent
        self._server(self.s_isn + 1 + offset, ack, ACK | PSH, data, gap_us)

    def c_ack(self) -> None:
        self._client(self.c_isn + 1 + self.c_sent, self.s_isn + 1 + self.s_sent, ACK, b"")

    def s_ack(self) -> None:
        self._server(self.s_isn + 1 + self.s_sent, self.c_isn + 1 + self.c_sent, ACK, b"")

    def close(self) -> None:
        c_end, s_end = self.c_isn + 1 + self.c_sent, self.s_isn + 1 + self.s_sent
        self._client(c_end, s_end, FIN | ACK, b"")
        self._server(s_end, c_end + 1, FIN | ACK, b"")
        self._client(c_end + 1, s_end + 1, ACK, b"")


def _chunks(data: bytes, size: int) -> list[tuple[int, bytes]]:
    return [(i, data[i : i + size]) for i in range(0, len(data), size)]


def _session(wire: Wire, rng: random.Random, server: str, port: int, client: str = CLIENT):
    return Session(
        wire, client, rng.randrange(32768, 60999), server, port, rng.getrandbits(32),
        rng.getrandbits(32),
    )  # fmt: skip


def http_request(path: str, host: str, rng: random.Random) -> bytes:
    agent = rng.choice(["curl/8.5.0", "Mozilla/5.0 (X11; Linux x86_64)", "python-requests/2.32"])
    return (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nAccept: */*\r\n\r\n"
    ).encode()


def http_response(rng: random.Random, size: int = 300) -> bytes:
    words = ["alpha", "bravo", "delta", "echo", "foxtrot", "gamma", "hotel", "india", "kilo"]
    body = " ".join(rng.choice(words) for _ in range(size // 6))[:size].encode()
    head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nContent-Type: text/plain\r\n\r\n"
    return head.encode() + body


# --- scenarios ---------------------------------------------------------------------------


def clean_http(wire: Wire, rng: random.Random, target: str, path: str) -> None:
    s = _session(wire, rng, target, 80)
    s.handshake()
    s.c_seg(0, http_request(path, "shop.example", rng))
    s.s_ack()
    response = http_response(rng)
    for offset, chunk in _chunks(response, 200):
        s.s_seg(offset, chunk)
    s.c_ack()
    s.close()


def dns_exchange(wire: Wire, rng: random.Random, server: str) -> None:
    ident = rng.getrandbits(16)
    sport = rng.randrange(32768, 60999)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in "updates.example.net".split(".")) + b"\0"
    question = qname + struct.pack(">HH", 1, 1)
    query = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + aton("203.0.113.7")
    reply = struct.pack(">HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question + answer
    wire.emit(ipv4_packet(CLIENT, server, 17, udp_datagram(CLIENT, server, sport, 53, query), 7))
    wire.emit(ipv4_packet(server, CLIENT, 17, udp_datagram(server, CLIENT, 53, sport, reply), 8))


ATTACK_B = b"GET /cgi"
ATTACK_C = b"-bin/phf"
_FILL_B = {"b1": b"GET /img", "b2": b"GET /css", "b5": b"GET /js/"}
_FILL_C = {"c1": b"-bin/phx", "c3": b"-bin/php", "c5": b"-bin/pho"}
_FINAL_PAIR = {
    "first": ("b1", "c1"),
    "last": ("b5", "c5"),
    "bsd": ("b2", "c1"),
    "linux": ("b2", "c5"),
}
D3 = b"\r\n\r\nend."


def frag_blocks(visible: str | None) -> dict[str, bytes]:
    """Block contents of the hand layout. With `visible=None` every overlap is byte-identical."""
    if visible is None:
        return {
            "b1": _FILL_B["b1"], "b2": _FILL_B["b1"], "b5": _FILL_B["b1"],
            "c1": _FILL_C["c1"], "c3": _FILL_C["c1"], "c5": _FILL_C["c1"], "d3": D3,
        }  # fmt: skip
    blocks = {**_FILL_B, **_FILL_C, "d3": D3}
    b_key, c_key = _FINAL_PAIR[visible]
    blocks[b_key], blocks[c_key] = ATTACK_B, ATTACK_C
    return blocks


def hand_fragments(blocks: dict[str, bytes], header: bytes) -> list[tuple[int, bool, bytes]]:
    """(offset in 8-byte units, more-fragments, data) in arrival order Fa, Fb, Fc, Fe."""
    return [
        (1, True, blocks["b1"] + blocks["c1"]),
        (0, True, header + blocks["b2"]),
        (2, False, blocks["c3"] + blocks["d3"]),
        (1, True, blocks["b5"] + blocks["c5"]),
    ]


def frag_overlap(wire: Wire, rng: random.Random, target: str, visible: str | None) -> None:
    ident = rng.getrandbits(16)
    sport = rng.randrange(32768, 60999)
    header = struct.pack(">HHHH", sport, UDP_PORT, 32, 0)
    for offset, more, data in hand_fragments(frag_blocks(visible), header):
        wire.emit(
            ipv4_packet(CLIENT, target, 17, data, ident, more=more, offset=offset * 8), gap_us=200
        )


def tcp_overlap(
    wire: Wire, rng: random.Random, target: str, marker: bytes, first_wins: bool, post: bool
) -> None:
    """Request whose middle is covered by two overlapping segments; one reading hides `marker`."""
    benign = bytes(rng.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in marker)
    if marker == PHF:
        benign = marker[:-1] + b"p"
    head = b"POST /upload HTTP/1.0\r\nContent-Length: 40\r\n\r\nid=" if post else b"GET "
    tail = b"&note=thanks\r\n" if post else b"?Qalias=x%0a/bin/cat%20/etc/passwd HTTP/1.0\r\n\r\n"
    x_region, y_region = (marker, benign) if first_wins else (benign, marker)
    h, r = len(head), len(marker)
    stream = head + x_region + tail
    y_segment = stream[h - 2 : h] + y_region + tail[:2]
    s = _session(wire, rng, target, 80)
    s.handshake()
    s.c_seg(0, head)
    s.c_seg(h + r, tail)
    s.c_seg(h, x_region)
    s.c_seg(h - 2, y_segment)
    s.s_ack()
    s.s_seg(0, http_response(rng, 120))
    s.c_ack()
    s.close()


def isn_wrap_payload(rng: random.Random) -> bytes:
    lines = [f"record {i:03d} {rng.getrandbits(32):08x}\n" for i in range(30)]
    return "".join(lines).encode()[:600]


def isn_wrap(wire: Wire, rng: random.Random, target: str) -> None:
    payload = isn_wrap_payload(rng)
    s = _session(wire, rng, target, 8080)
    s.c_isn = 0xFFFFFF00
    s.handshake()
    for offset, chunk in _chunks(payload, 100):
        s.c_seg(offset, chunk)
    s.s_ack()
    s.close()


def retransmit_benign(wire: Wire, rng: random.Random, target: str) -> None:
    request = http_request("/cgi-bin/phone?id=3", "shop.example", rng) * 2
    s = _session(wire, rng, target, 80)
    s.handshake()
    chunks = _chunks(request, 60)
    for offset, chunk in chunks:
        s.c_seg(offset, chunk)
        s.c_seg(offset, chunk, gap_us=3000)  # identical copy
    s.c_seg(*chunks[0], gap_us=5000)  # late retransmission of the first segment
    s.s_ack()
    s.close()


@dataclass(frozen=True)
class Attack:
    sid: int
    layer: str
    policy: str


@dataclass(frozen=True)
class Scenario:
    name: str
    target: str
    summary: str
    build: Callable[[Wire, random.Random, str], None]
    attack: Attack | None = None
    vlan: int | None = None


def _scenarios() -> list[Scenario]:
    return [
        Scenario("frag-overlap-linux", "10.0.0.10", "overlapping fragments, visible to linux",
                 lambda w, r, t: frag_overlap(w, r, t, "linux"),
                 Attack(SID_FRAG_PHF, "frag", "linux")),
        Scenario("frag-overlap-bsd", "10.0.0.20", "overlapping fragments, visible to bsd",
                 lambda w, r, t: frag_overlap(w, r, t, "bsd"),
                 Attack(SID_FRAG_PHF, "frag", "bsd")),
        Scenario("frag-overlap-first", "10.0.0.30", "overlapping fragments, visible to first",
                 lambda w, r, t: frag_overlap(w, r, t, "first"),
                 Attack(SID_FRAG_PHF, "frag", "first")),
        Scenario("tcp-overlap-first", "10.0.0.30", "overlapping TCP segments, first-wins host",
                 lambda w, r, t: tcp_overlap(w, r, t, PHF, True, False),
                 Attack(SID_TCP_PHF, "tcp", "first")),
        Scenario("tcp-overlap-last", "10.0.0.40", "overlapping TCP segments, last-wins host",
                 lambda w, r, t: tcp_overlap(w, r, t, PHF, False, False),
                 Attack(SID_TCP_PHF, "tcp", "last")),
        Scenario("tcp-overlap-first-hex", "10.0.0.30", "shellcode marker, first-wins host",
                 lambda w, r, t: tcp_overlap(w, r, t, SHELLCODE, True, True),
                 Attack(SID_TCP_SHELLCODE, "tcp", "first")),
        Scenario("clean-http-a", "10.0.0.10", "ordinary HTTP session",
                 lambda w, r, t: clean_http(w, r, t, "/cgi-bin/status")),
        Scenario("clean-http-b", "10.0.0.40", "HTTP session with a near-miss path",
                 lambda w, r, t: clean_http(w, r, t, "/cgi-bin/phone?id=7")),
        Scenario("clean-dns", "10.0.0.53", "DNS exchange inside an 802.1Q tag",
                 lambda w, r, t: dns_exchange(w, r, t), vlan=100),
        Scenario("retransmit-benign", "10.0.0.30", "identical-byte retransmissions",
                 retransmit_benign),
        Scenario("isn-wrap", "10.0.0.20", "flow whose sequence numbers wrap",
                 isn_wrap),
        Scenario("frag-identical-overlap", "10.0.0.10", "overlapping fragments, same bytes",
                 lambda w, r, t: frag_overlap(w, r, t, None)),
    ]  # fmt: skip


SCENARIOS: dict[str, Scenario] = {s.name: s for s in _scenarios()}


def scenario_rng(name: str, seed: int) -> random.Random:
    return random.Random(f"splitseam:{seed}:{name}")


def build_capture(name: str, seed: int = 1) -> PcapFile:
    if name not in SCENARIOS:
        raise KeyError(f"unknown scenario {name!r}; choose from {', '.join(SCENARIOS)}")
    scenario = SCENARIOS[name]
    index = list(SCENARIOS).index(name)
    wire = Wire(T0 + 3600 * index, scenario.vlan)
    scenario.build(wire, scenario_rng(name, seed), scenario.target)
    return wire.pcap()


def truth(seed: int = 1) -> dict:
    captures = []
    for name, sc in sorted(SCENARIOS.items()):
        atk = sc.attack
        column = f"{atk.layer}:{atk.policy}" if atk else None
        captures.append(
            {
                "capture": f"{name}.pcap",
                "scenario": name,
                "summary": sc.summary,
                "target": sc.target,
                "attack": atk is not None,
                "sid": atk.sid if atk else None,
                "visible_under": column,
                "expected": {column: [atk.sid]} if atk else {},
            }
        )
    return {"seed": seed, "captures": captures}


def write_example_set(out_dir: str | Path, seed: int = 1) -> list[Path]:
    """Write every scenario as a pcap plus truth.json into `out_dir`."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name in sorted(SCENARIOS):
        path = out / f"{name}.pcap"
        path.write_bytes(dumps(build_capture(name, seed)))
        written.append(path)
    truth_path = out / "truth.json"
    truth_path.write_text(
        json.dumps(truth(seed), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    written.append(truth_path)
    return written
