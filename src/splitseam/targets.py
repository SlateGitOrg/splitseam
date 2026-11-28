"""Target map: which overlap policies apply to traffic addressed to which hosts.

    [defaults]
    fragments = "first"
    tcp = "first"

    [targets."10.0.0.10/32"]
    fragments = "linux"

The most specific (longest) matching prefix wins; keys a target omits fall back to the defaults.
A policy of None switches that layer off for the host, which `splitseam matrix` uses to vary one
layer at a time.
"""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from splitseam import frag, stream


class TargetsError(ValueError):
    """Raised for an invalid target map."""


@dataclass(frozen=True)
class TargetPolicy:
    fragments: str | None = "first"
    tcp: str | None = "first"

    def __post_init__(self) -> None:
        if self.fragments is not None and self.fragments not in frag.POLICIES:
            raise TargetsError(f"unknown fragment policy {self.fragments!r}")
        if self.tcp is not None and self.tcp not in stream.POLICIES:
            raise TargetsError(f"unknown tcp policy {self.tcp!r}")


@dataclass
class TargetMap:
    default: TargetPolicy = field(default_factory=TargetPolicy)
    entries: list[tuple[ipaddress.IPv4Network, TargetPolicy]] = field(default_factory=list)
    _cache: dict[str, TargetPolicy] = field(default_factory=dict, repr=False)

    @classmethod
    def uniform(cls, fragments: str | None, tcp: str | None) -> TargetMap:
        return cls(default=TargetPolicy(fragments, tcp))

    def lookup(self, ip: str) -> TargetPolicy:
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        addr = ipaddress.IPv4Address(ip)
        best: tuple[int, TargetPolicy] | None = None
        for net, policy in self.entries:
            if addr in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, policy)
        result = best[1] if best else self.default
        self._cache[ip] = result
        return result


_KEYS = {"fragments", "tcp"}


def _policy(table: object, base: TargetPolicy, where: str) -> TargetPolicy:
    if not isinstance(table, dict):
        raise TargetsError(f"{where} must be a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise TargetsError(f"{where}: unknown key {unknown[0]!r}")
    return TargetPolicy(
        fragments=table.get("fragments", base.fragments), tcp=table.get("tcp", base.tcp)
    )


def parse_targets(text: str) -> TargetMap:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise TargetsError(f"invalid TOML: {exc}") from exc
    unknown = sorted(set(doc) - {"defaults", "targets"})
    if unknown:
        raise TargetsError(f"unknown section {unknown[0]!r}")
    default = _policy(doc.get("defaults", {}), TargetPolicy(), "[defaults]")
    entries = []
    targets = doc.get("targets", {})
    if not isinstance(targets, dict):
        raise TargetsError("[targets] must be a table of CIDR blocks")
    for cidr, table in targets.items():
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError as exc:
            raise TargetsError(f"bad CIDR {cidr!r}") from exc
        entries.append((net, _policy(table, default, f"[targets.{cidr!r}]")))
    return TargetMap(default=default, entries=entries)


def load_targets(path: str | Path) -> TargetMap:
    return parse_targets(Path(path).read_text(encoding="utf-8"))
