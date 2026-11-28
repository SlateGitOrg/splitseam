import struct

import pytest

from splitseam import pcap
from splitseam.pcap import PcapError, PcapFile, Record

VARIANTS = [(False, False), (False, True), (True, False), (True, True)]


def sample(big_endian: bool, nanosecond: bool, linktype: int = pcap.LINKTYPE_ETHERNET) -> PcapFile:
    frac = 123_456_789 if nanosecond else 123_456
    return PcapFile(
        records=[
            Record(1_700_000_000, frac, 60, bytes(range(60))),
            Record(1_700_000_001, 5, 200, b"\xde\xad\xbe\xef" * 10),  # snapped: orig_len > data
            Record(1_700_000_002, 0, 0, b""),
        ],
        linktype=linktype,
        big_endian=big_endian,
        nanosecond=nanosecond,
        snaplen=96,
    )


@pytest.mark.parametrize(("big_endian", "nanosecond"), VARIANTS)
def test_roundtrip_is_byte_identical(big_endian, nanosecond):
    original = sample(big_endian, nanosecond)
    raw = pcap.dumps(original)
    parsed = pcap.loads(raw)
    assert parsed == original
    assert pcap.dumps(parsed) == raw


@pytest.mark.parametrize(("big_endian", "nanosecond"), VARIANTS)
def test_reader_accepts_hand_built_file(big_endian, nanosecond):
    end = ">" if big_endian else "<"
    magic = pcap.MAGIC_NS if nanosecond else pcap.MAGIC_US
    raw = struct.pack(end + "IHHiIII", magic, 2, 4, 0, 0, 65535, 101)
    raw += struct.pack(end + "IIII", 10, 250, 3, 3) + b"abc"
    parsed = pcap.loads(raw)
    assert parsed.linktype == pcap.LINKTYPE_RAW
    assert parsed.big_endian is big_endian and parsed.nanosecond is nanosecond
    assert parsed.records == [Record(10, 250, 3, b"abc")]
    scale = 1e9 if nanosecond else 1e6
    assert parsed.timestamp(parsed.records[0]) == pytest.approx(10 + 250 / scale)


def test_bad_magic_and_short_file():
    with pytest.raises(PcapError, match="bad pcap magic"):
        pcap.loads(b"\x00" * 24)
    with pytest.raises(PcapError, match="shorter"):
        pcap.loads(b"\xd4\xc3\xb2\xa1")


def test_pcapng_is_rejected_with_a_hint():
    with pytest.raises(PcapError, match="pcapng"):
        pcap.loads(bytes.fromhex("0a0d0d0a") + b"\x00" * 28)


def test_truncated_record_is_an_error():
    raw = pcap.dumps(sample(False, False))
    with pytest.raises(PcapError, match="truncated"):
        pcap.loads(raw[:-1])
    with pytest.raises(PcapError, match="truncated"):
        pcap.loads(raw[:30])


def test_timestamp_is_a_float_with_sub_microsecond_error_at_current_epoch_times():
    parsed = PcapFile(nanosecond=True)
    record = Record(1_700_000_000, 999_999_999, 4, b"abcd")
    assert parsed.timestamp(record) == pytest.approx(1_700_000_000.999999999, abs=1e-6)
    assert (record.ts_sec, record.ts_frac) == (1_700_000_000, 999_999_999)  # exact source
