"""Classic libpcap reader and writer.

Supports the microsecond (0xa1b2c3d4) and nanosecond (0xa1b23c4d) magics in both byte orders.
Reading and then writing a file reproduces it byte for byte as long as every record's captured
length equals its data length, which the format requires.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

MAGIC_US = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
PCAPNG_MAGIC = 0x0A0D0D0A
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
MAX_RECORD_LEN = 0x40000

_GLOBAL_LEN = 24
_RECORD_LEN = 16


class PcapError(ValueError):
    """Raised for files that are not valid classic pcap captures."""


@dataclass(frozen=True)
class Record:
    """One captured frame. `ts_frac` is in microseconds or nanoseconds, per the file."""

    ts_sec: int
    ts_frac: int
    orig_len: int
    data: bytes


@dataclass
class PcapFile:
    records: list[Record] = field(default_factory=list)
    linktype: int = LINKTYPE_ETHERNET
    big_endian: bool = False
    nanosecond: bool = False
    version: tuple[int, int] = (2, 4)
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 65535

    def timestamp(self, record: Record) -> float:
        """Capture time in seconds as a float. A float holds about 15 to 16 significant digits,
        so at current epoch times the sub-second part is exact to roughly 2e-7 s: enough for
        every timeout and ordering decision here, not for nanosecond arithmetic. The exact
        value is `record.ts_sec` and `record.ts_frac`."""
        scale = 1_000_000_000 if self.nanosecond else 1_000_000
        return record.ts_sec + record.ts_frac / scale


def _order(big_endian: bool) -> str:
    return ">" if big_endian else "<"


def loads(raw: bytes) -> PcapFile:
    """Parse a classic pcap file held in memory."""
    if len(raw) < _GLOBAL_LEN:
        raise PcapError("file is shorter than the 24-byte pcap global header")
    magic_le = struct.unpack_from("<I", raw, 0)[0]
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if PCAPNG_MAGIC in (magic_le, magic_be):
        raise PcapError("pcapng files are not supported; convert with 'editcap -F pcap'")
    if magic_le in (MAGIC_US, MAGIC_NS):
        big_endian, nanosecond = False, magic_le == MAGIC_NS
    elif magic_be in (MAGIC_US, MAGIC_NS):
        big_endian, nanosecond = True, magic_be == MAGIC_NS
    else:
        raise PcapError(f"bad pcap magic 0x{magic_le:08x}")
    end = _order(big_endian)
    _, vmaj, vmin, thiszone, sigfigs, snaplen, linktype = struct.unpack_from(
        end + "IHHiIII", raw, 0
    )
    pcap = PcapFile(
        linktype=linktype,
        big_endian=big_endian,
        nanosecond=nanosecond,
        version=(vmaj, vmin),
        thiszone=thiszone,
        sigfigs=sigfigs,
        snaplen=snaplen,
    )
    pos = _GLOBAL_LEN
    while pos < len(raw):
        if pos + _RECORD_LEN > len(raw):
            raise PcapError(f"truncated record header at byte {pos}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(end + "IIII", raw, pos)
        pos += _RECORD_LEN
        if incl_len > MAX_RECORD_LEN or pos + incl_len > len(raw):
            raise PcapError(f"truncated or oversized record body at byte {pos}")
        pcap.records.append(Record(ts_sec, ts_frac, orig_len, raw[pos : pos + incl_len]))
        pos += incl_len
    return pcap


def dumps(pcap: PcapFile) -> bytes:
    """Serialise a capture in its own byte order and timestamp resolution."""
    end = _order(pcap.big_endian)
    magic = MAGIC_NS if pcap.nanosecond else MAGIC_US
    out = bytearray(
        struct.pack(
            end + "IHHiIII",
            magic,
            pcap.version[0],
            pcap.version[1],
            pcap.thiszone,
            pcap.sigfigs,
            pcap.snaplen,
            pcap.linktype,
        )
    )
    for rec in pcap.records:
        out += struct.pack(end + "IIII", rec.ts_sec, rec.ts_frac, len(rec.data), rec.orig_len)
        out += rec.data
    return bytes(out)


def read_pcap(path: str | Path) -> PcapFile:
    return loads(Path(path).read_bytes())


def write_pcap(path: str | Path, pcap: PcapFile) -> None:
    Path(path).write_bytes(dumps(pcap))
