"""Shared test helpers."""

from __future__ import annotations

import re

from splitseam import craft
from splitseam.frag import Fragment


def clean(text: str) -> str:
    """Strip ANSI codes and collapse whitespace so CLI assertions survive any terminal width."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"\s+", " ", text).strip()


class FakeClock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def fragment(offset_units: int, more: bool, data: bytes, ident: int = 7) -> Fragment:
    return Fragment("10.0.0.5", "10.0.0.10", 17, ident, offset_units * 8, more, data)


def reuse_capture():
    wire = craft.Wire(1_700_000_000)
    c, d = "10.0.0.5", "10.0.0.10"

    def send(seq, flags, payload=b""):
        wire.emit(
            craft.ipv4_packet(
                c, d, 6, craft.tcp_segment(c, d, 40000, 80, seq, 0, flags, payload), 1
            )
        )

    send(100, 0x02)
    send(101, 0x10, b"GET /index HTTP/1.0\r\n")
    send(122, 0x11)  # FIN
    send(9000, 0x02)  # same tuple, new ISN
    send(9001, 0x10, b"GET /cgi-bin/phf HTTP/1.0\r\n")
    return wire.pcap()
