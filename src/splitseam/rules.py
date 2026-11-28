"""Parser for a Suricata-like rule subset.

    alert tcp|udp|ip <src> <sport> -> <dst> <dport> (msg:"..."; content:"..."; nocase;
        offset:N; depth:N; sid:N;)

Addresses are `any`, an IPv4 address or a CIDR block. Ports are `any`, a number or `lo:hi`.
`nocase`, `offset` and `depth` modify the most recent `content`. The search window of a content
starts at `offset` and, with `depth`, ends `depth` bytes later. A rule matches when every content
matches. Any other keyword raises `RuleError` naming it.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace

PROTOCOLS = ("tcp", "udp", "ip")
_HEADER = re.compile(
    r"^(?P<action>\S+)\s+(?P<proto>\S+)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s+(?P<dir>\S+)\s+"
    r"(?P<dst>\S+)\s+(?P<dport>\S+)\s*\((?P<opts>.*)\)\s*$"
)


class RuleError(ValueError):
    """Raised for a rule that is malformed or uses an unsupported feature."""


@dataclass(frozen=True)
class Content:
    pattern: bytes
    nocase: bool = False
    offset: int = 0
    depth: int | None = None


@dataclass(frozen=True)
class AddrSpec:
    net: ipaddress.IPv4Network | None  # None means any

    def matches(self, ip: str | int) -> bool:
        """True when `ip` (dotted quad or its integer value) lies in the block."""
        if self.net is None:
            return True
        value = int(ipaddress.IPv4Address(ip)) if isinstance(ip, str) else ip
        return int(self.net.network_address) <= value <= int(self.net.broadcast_address)


@dataclass(frozen=True)
class PortSpec:
    low: int = 0
    high: int = 65535
    any: bool = True

    def matches(self, port: int) -> bool:
        return self.any or self.low <= port <= self.high


@dataclass(frozen=True)
class Rule:
    sid: int
    msg: str
    proto: str
    src: AddrSpec
    sport: PortSpec
    dst: AddrSpec
    dport: PortSpec
    contents: tuple[Content, ...]

    def header_matches(
        self, proto: str, src: str | int, sport: int, dst: str | int, dport: int
    ) -> bool:
        """Addresses may be dotted quads or integers, so a caller that checks many rules
        can parse each address once."""
        return (
            (self.proto == "ip" or self.proto == proto)
            and self.src.matches(src)
            and self.sport.matches(sport)
            and self.dst.matches(dst)
            and self.dport.matches(dport)
        )


def _addr(text: str) -> AddrSpec:
    if text == "any":
        return AddrSpec(None)
    try:
        return AddrSpec(ipaddress.IPv4Network(text, strict=False))
    except ValueError as exc:
        raise RuleError(f"unsupported address {text!r}") from exc


def _port(text: str) -> PortSpec:
    if text == "any":
        return PortSpec()
    m = re.fullmatch(r"(\d+)(?::(\d+))?", text)
    if not m:
        raise RuleError(f"unsupported port {text!r}")
    low = int(m.group(1))
    high = int(m.group(2)) if m.group(2) else low
    if not (0 <= low <= high <= 65535):
        raise RuleError(f"port out of range {text!r}")
    return PortSpec(low, high, False)


def _split_options(text: str) -> list[tuple[str, str | None]]:
    """Split `key:value; key; ...` on semicolons that are outside double quotes."""
    parts: list[str] = []
    cur: list[str] = []
    in_quote = escaped = False
    for ch in text:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            cur.append(ch)
            escaped = True
        elif ch == '"':
            cur.append(ch)
            in_quote = not in_quote
        elif ch == ";" and not in_quote:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if in_quote:
        raise RuleError("unterminated quoted string")
    if "".join(cur).strip():
        parts.append("".join(cur))
    out = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        key, sep, value = part.partition(":")
        out.append((key.strip().lower(), value.strip() if sep else None))
    return out


def _unquote(value: str | None, keyword: str) -> str:
    if value is None or len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        raise RuleError(f"{keyword} needs a double-quoted value")
    return value[1:-1]


def parse_content(quoted: str) -> bytes:
    """Decode a content string: literal text with `|hex hex|` runs and backslash escapes."""
    out = bytearray()
    hex_mode = False
    hex_run: list[str] = []
    i = 0
    while i < len(quoted):
        ch = quoted[i]
        if ch == "|":
            if hex_mode:
                digits = "".join(hex_run).replace(" ", "")
                if len(digits) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", digits):
                    raise RuleError(f"bad hex run |{''.join(hex_run)}|")
                out += bytes.fromhex(digits)
                hex_run = []
            hex_mode = not hex_mode
        elif hex_mode:
            hex_run.append(ch)
        elif ch == "\\":
            i += 1
            if i >= len(quoted):
                raise RuleError("dangling backslash in content")
            out += quoted[i].encode("utf-8")
        else:
            out += ch.encode("utf-8")
        i += 1
    if hex_mode:
        raise RuleError("unterminated |hex| run")
    if not out:
        raise RuleError("empty content")
    return bytes(out)


def _int(value: str | None, keyword: str) -> int:
    if value is None or not re.fullmatch(r"\d+", value):
        raise RuleError(f"{keyword} needs a non-negative integer")
    return int(value)


def parse_rule(line: str) -> Rule:
    m = _HEADER.match(line.strip())
    if not m:
        raise RuleError("expected: alert <proto> <src> <sport> -> <dst> <dport> (options)")
    if m["action"] != "alert":
        raise RuleError(f"unsupported action {m['action']!r}")
    if m["proto"] not in PROTOCOLS:
        raise RuleError(f"unsupported protocol {m['proto']!r}")
    if m["dir"] != "->":
        raise RuleError(f"unsupported direction {m['dir']!r}")
    contents: list[Content] = []
    sid: int | None = None
    msg = ""

    def modify(keyword: str, **changes: object) -> None:
        if not contents:
            raise RuleError(f"{keyword} without a preceding content")
        contents[-1] = replace(contents[-1], **changes)

    for keyword, value in _split_options(m["opts"]):
        if keyword == "msg":
            msg = _unquote(value, "msg")
        elif keyword == "sid":
            sid = _int(value, "sid")
        elif keyword == "content":
            contents.append(Content(parse_content(_unquote(value, "content"))))
        elif keyword == "nocase":
            modify(keyword, nocase=True)
        elif keyword == "offset":
            modify(keyword, offset=_int(value, "offset"))
        elif keyword == "depth":
            depth = _int(value, "depth")
            if depth == 0:
                raise RuleError("depth must be at least 1")
            modify(keyword, depth=depth)
        else:
            raise RuleError(f"unsupported rule keyword {keyword!r}")
    if sid is None:
        raise RuleError("rule has no sid")
    if not contents:
        raise RuleError("rule needs at least one content")
    return Rule(
        sid=sid,
        msg=msg,
        proto=m["proto"],
        src=_addr(m["src"]),
        sport=_port(m["sport"]),
        dst=_addr(m["dst"]),
        dport=_port(m["dport"]),
        contents=tuple(contents),
    )


def parse_rules(text: str) -> list[Rule]:
    rules: list[Rule] = []
    seen: set[int] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            rule = parse_rule(line)
        except RuleError as exc:
            raise RuleError(f"line {lineno}: {exc}") from exc
        if rule.sid in seen:
            raise RuleError(f"line {lineno}: duplicate sid {rule.sid}")
        seen.add(rule.sid)
        rules.append(rule)
    return rules
