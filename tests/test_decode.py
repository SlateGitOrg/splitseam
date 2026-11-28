import struct

import pytest

from splitseam import craft
from splitseam.decode import (
    ACK,
    SYN,
    DecodeError,
    decode_ipv4,
    decode_tcp,
    decode_udp,
    internet_checksum,
    link_payload,
)
from splitseam.engine import Pipeline
from splitseam.pcap import LINKTYPE_ETHERNET, LINKTYPE_RAW, PcapFile, Record
from splitseam.targets import TargetMap


def test_checksum_matches_a_published_example():
    header = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
    assert internet_checksum(header) == 0xB861


def test_ipv4_decode_fields_and_options_skipped():
    packet = craft.ipv4_packet(
        "10.1.2.3", "10.4.5.6", 17, b"payload!", 0xBEEF, more=True, offset=16
    )
    ip = decode_ipv4(packet)
    assert (ip.src, ip.dst, ip.proto, ip.ident) == ("10.1.2.3", "10.4.5.6", 17, 0xBEEF)
    assert ip.more_fragments and ip.frag_offset == 16 and ip.payload == b"payload!"
    # Same packet with a 4-byte option block: IHL 6, checksum recomputed.
    opts = bytearray(packet[:20] + b"\x01\x01\x01\x00" + packet[20:])
    opts[0] = 0x46
    opts[2:4] = struct.pack(">H", len(opts))
    opts[10:12] = b"\x00\x00"
    opts[10:12] = struct.pack(">H", internet_checksum(bytes(opts[:24])))
    assert decode_ipv4(bytes(opts)).payload == b"payload!"


def test_ethernet_padding_is_trimmed_by_total_length():
    packet = craft.ipv4_packet("10.0.0.1", "10.0.0.2", 17, b"xy", 1) + b"\x00" * 20
    assert decode_ipv4(packet).payload == b"xy"


def test_flipped_header_byte_fails_checksum():
    packet = bytearray(craft.ipv4_packet("10.0.0.1", "10.0.0.2", 6, b"data", 9))
    packet[8] ^= 0x01  # TTL
    with pytest.raises(DecodeError) as err:
        decode_ipv4(bytes(packet))
    assert err.value.reason == "checksum"


def test_pipeline_counts_the_bad_checksum_packet_as_skipped():
    good = craft.ipv4_packet(
        "10.0.0.5", "10.0.0.10", 17, craft.udp_datagram("10.0.0.5", "10.0.0.10", 1, 2, b"hi"), 1
    )
    bad = bytearray(good)
    bad[1] ^= 0x04  # DSCP/ECN byte
    records = [Record(1, 0, len(p), p) for p in (good, bytes(bad))]
    pipe = Pipeline(TargetMap())
    pipe.feed_pcap(PcapFile(records=records, linktype=LINKTYPE_RAW))
    pipe.finish()
    assert pipe.stats.packets == 2 and pipe.stats.decoded == 1
    assert pipe.stats.skipped_checksum == 1
    assert [e.payload for e in pipe.udp] == [b"hi"]


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"\x45\x00", "truncated"),
        (b"\x65" + b"\x00" * 19, "not_ipv4"),
        (b"\x43" + b"\x00" * 19, "bad_header"),
        (b"\x45\x00\x00\x28" + b"\x00" * 16, "truncated"),  # total length beyond the data
    ],
)
def test_ipv4_bounds_checks(data, reason):
    with pytest.raises(DecodeError) as err:
        decode_ipv4(data)
    assert err.value.reason == reason


def test_vlan_tag_and_raw_linktype():
    packet = craft.ipv4_packet("10.0.0.1", "10.0.0.2", 17, b"zz", 3)
    wire = craft.Wire(1, vlan=42)
    wire.emit(packet)
    frame = wire.records[0].data
    assert link_payload(frame, LINKTYPE_ETHERNET) == packet
    assert link_payload(packet, LINKTYPE_RAW) == packet


def test_non_ipv4_ethertype_and_unknown_linktype():
    arp = b"\xff" * 6 + b"\x02" * 6 + b"\x08\x06" + b"\x00" * 28
    with pytest.raises(DecodeError) as err:
        link_payload(arp, LINKTYPE_ETHERNET)
    assert err.value.reason == "not_ipv4"
    with pytest.raises(DecodeError, match="linktype"):
        link_payload(b"x", 228)
    with pytest.raises(DecodeError, match="truncated"):
        link_payload(b"\x00" * 10, LINKTYPE_ETHERNET)


def test_tcp_and_udp_decode():
    seg = craft.tcp_segment("10.0.0.1", "10.0.0.2", 1234, 80, 0xFFFFFFFF, 7, SYN | ACK, b"abc")
    tcp = decode_tcp(seg)
    assert (tcp.sport, tcp.dport, tcp.seq, tcp.ack) == (1234, 80, 0xFFFFFFFF, 7)
    assert tcp.syn and not tcp.fin and not tcp.rst and tcp.payload == b"abc"
    udp = decode_udp(craft.udp_datagram("10.0.0.1", "10.0.0.2", 5, 6, b"hello"))
    assert (udp.sport, udp.dport, udp.payload) == (5, 6, b"hello")


def test_l4_bounds_checks():
    with pytest.raises(DecodeError, match="truncated"):
        decode_tcp(b"\x00" * 19)
    with pytest.raises(DecodeError, match="bad_header"):
        decode_tcp(b"\x00" * 12 + b"\x40" + b"\x00" * 7)  # data offset 16 < 20
    with pytest.raises(DecodeError, match="truncated"):
        decode_tcp(b"\x00" * 12 + b"\xf0" + b"\x00" * 7)  # options run past the segment
    with pytest.raises(DecodeError, match="truncated"):
        decode_udp(b"\x00\x01\x00\x02\x00\x20\x00\x00ab")  # length field beyond the data
