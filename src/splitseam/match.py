"""Aho-Corasick multi-pattern prefilter and per-rule verification."""

from __future__ import annotations

import ipaddress
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from splitseam.rules import Rule


class AhoCorasick:
    """Multi-pattern byte matcher built from scratch.

    `search` returns every `(pattern_index, end)` pair where `data[end - len(pattern):end]`
    equals the pattern, with `end` exclusive. Duplicate patterns each report under their own
    index.
    """

    def __init__(self, patterns: Sequence[bytes]) -> None:
        self.patterns = list(patterns)
        self._goto: list[dict[int, int]] = [{}]
        self._fail: list[int] = [0]
        self._out: list[list[int]] = [[]]
        for index, pattern in enumerate(self.patterns):
            if not pattern:
                raise ValueError("empty pattern")
            node = 0
            for byte in pattern:
                nxt = self._goto[node].get(byte)
                if nxt is None:
                    nxt = len(self._goto)
                    self._goto.append({})
                    self._fail.append(0)
                    self._out.append([])
                    self._goto[node][byte] = nxt
                node = nxt
            self._out[node].append(index)
        queue: deque[int] = deque(self._goto[0].values())
        while queue:
            node = queue.popleft()
            for byte, child in self._goto[node].items():
                fallback = self._fail[node]
                while fallback and byte not in self._goto[fallback]:
                    fallback = self._fail[fallback]
                self._fail[child] = self._goto[fallback].get(byte, 0)
                if self._fail[child] == child:
                    self._fail[child] = 0
                self._out[child] = self._out[child] + self._out[self._fail[child]]
                queue.append(child)

    def search(self, data: bytes) -> list[tuple[int, int]]:
        hits: list[tuple[int, int]] = []
        node = 0
        goto, fail, out = self._goto, self._fail, self._out
        for pos, byte in enumerate(data):
            while node and byte not in goto[node]:
                node = fail[node]
            node = goto[node].get(byte, 0)
            for index in out[node]:
                hits.append((index, pos + 1))
        return hits


def naive_search(patterns: Sequence[bytes], data: bytes) -> list[tuple[int, int]]:
    """Reference implementation used to test the automaton."""
    hits = []
    for index, pattern in enumerate(patterns):
        start = data.find(pattern)
        while start >= 0:
            hits.append((index, start + len(pattern)))
            start = data.find(pattern, start + 1)
    return hits


@dataclass(frozen=True)
class Hit:
    rule: Rule
    offset: int  # start of the first content's earliest valid match


class Matcher:
    """Runs a rule set over reassembled payloads.

    All content patterns are folded to lower case and searched in one pass over the folded
    payload. Each candidate hit is then verified exactly: the original case for contents
    without `nocase`, and the `offset`/`depth` window.
    """

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = list(rules)
        self._slots: list[tuple[int, int]] = []  # pattern index -> (rule index, content index)
        patterns = []
        for ri, rule in enumerate(self.rules):
            for ci, content in enumerate(rule.contents):
                self._slots.append((ri, ci))
                patterns.append(content.pattern.lower())
        self._ac = AhoCorasick(patterns) if patterns else None

    def scan(
        self, data: bytes, proto: str, src: str, sport: int, dst: str, dport: int
    ) -> list[Hit]:
        if self._ac is None or not data:
            return []
        src_value = int(ipaddress.IPv4Address(src))  # parsed once, not once per rule
        dst_value = int(ipaddress.IPv4Address(dst))
        candidates = {
            ri
            for ri, rule in enumerate(self.rules)
            if rule.header_matches(proto, src_value, sport, dst_value, dport)
        }
        if not candidates:
            return []
        found: dict[tuple[int, int], int] = {}
        for pattern_index, end in self._ac.search(data.lower()):
            ri, ci = self._slots[pattern_index]
            if ri not in candidates:
                continue
            content = self.rules[ri].contents[ci]
            start = end - len(content.pattern)
            if start < content.offset:
                continue
            if content.depth is not None and end > content.offset + content.depth:
                continue
            if not content.nocase and data[start:end] != content.pattern:
                continue
            key = (ri, ci)
            if key not in found or start < found[key]:
                found[key] = start
        hits = []
        for ri in sorted(candidates):
            rule = self.rules[ri]
            if all((ri, ci) in found for ci in range(len(rule.contents))):
                hits.append(Hit(rule, found[(ri, 0)]))
        return hits
