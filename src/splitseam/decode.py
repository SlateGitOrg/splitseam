"""Bounds-checked Ethernet, IPv4, TCP and UDP decoders."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from splitseam.pcap import LINKTYPE_ETHERNET, LINKTYPE_RAW

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = (0x8100, 0x88A8)
PROTO_TCP = 6
PROTO_UDP = 17

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class DecodeError(Exception):
    """A frame that cannot be decoded. `reason` is a short stable label used for counters."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass(frozen=True)
class IPv4:
    src: str
    dst: str
    proto: int
    ident: int
    ttl: int
    more_fragments: bool
    frag_offset: int  # in bytes
    payload: bytes

    @property
    def is_fragment(self) -> bool:
        return self.more_fragments or self.frag_offset > 0


@dataclass(frozen=True)
class TCP:
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    window: int
    payload: bytes

    @property
    def syn(self) -> bool:
        return bool(self.flags & SYN)

    @property
    def fin(self) -> bool:
        return bool(self.flags & FIN)

    @property
    def rst(self) -> bool:
        return bool(self.flags & RST)


@dataclass(frozen=True)
class UDP:
    sport: int
    dport: int
    payload: bytes


def link_payload(data: bytes, linktype: int) -> bytes:
    """Strip the link layer and return the IP packet bytes."""
    if linktype == LINKTYPE_RAW:
        return data
    if linktype != LINKTYPE_ETHERNET:
        raise DecodeError("linktype", f"unsupported link type {linktype}")
    if len(data) < 14:
        raise DecodeError("truncated", "ethernet header")
    ethertype = struct.unpack_from(">H", data, 12)[0]
    pos = 14
    while ethertype in ETHERTYPE_VLAN:
        if len(data) < pos + 4:
            raise DecodeError("truncated", "802.1Q tag")
        ethertype = struct.unpack_from(">H", data, pos + 2)[0]
        pos += 4
    if ethertype != ETHERTYPE_IPV4:
        raise DecodeError("not_ipv4", f"ethertype 0x{ethertype:04x}")
    return data[pos:]


def internet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement sum of 16-bit words, folded and inverted."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _dotted(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def decode_ipv4(data: bytes) -> IPv4:
    if len(data) < 20:
        raise DecodeError("truncated", "ipv4 header")
    if data[0] >> 4 != 4:
        raise DecodeError("not_ipv4", "version nibble is not 4")
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20:
        raise DecodeError("bad_header", "ipv4 header length below 20")
    total_length = struct.unpack_from(">H", data, 2)[0]
    if total_length < ihl:
        raise DecodeError("bad_header", "ipv4 total length below header length")
    if total_length > len(data) or ihl > len(data):
        raise DecodeError("truncated", "ipv4 packet shorter than its total length")
    if internet_checksum(data[:ihl]) != 0:
        raise DecodeError("checksum", "ipv4 header checksum mismatch")
    ident = struct.unpack_from(">H", data, 4)[0]
    flags_frag = struct.unpack_from(">H", data, 6)[0]
    return IPv4(
        src=_dotted(data[12:16]),
        dst=_dotted(data[16:20]),
        proto=data[9],
        ident=ident,
        ttl=data[8],
        more_fragments=bool(flags_frag & 0x2000),
        frag_offset=(flags_frag & 0x1FFF) * 8,
        payload=data[ihl:total_length],
    )


def decode_tcp(data: bytes) -> TCP:
    if len(data) < 20:
        raise DecodeError("truncated", "tcp header")
    sport, dport, seq, ack, off_byte, flags, window = struct.unpack_from(">HHIIBBH", data, 0)
    offset = (off_byte >> 4) * 4
    if offset < 20:
        raise DecodeError("bad_header", "tcp data offset below 20")
    if offset > len(data):
        raise DecodeError("truncated", "tcp options")
    return TCP(sport, dport, seq, ack, flags, window, data[offset:])


def decode_udp(data: bytes) -> UDP:
    if len(data) < 8:
        raise DecodeError("truncated", "udp header")
    sport, dport, length = struct.unpack_from(">HHH", data, 0)
    if length < 8:
        raise DecodeError("bad_header", "udp length below 8")
    if length > len(data):
        raise DecodeError("truncated", "udp datagram shorter than its length field")
    return UDP(sport, dport, data[8:length])
