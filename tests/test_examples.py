"""End-to-end checks on the committed evasion set."""

import json
from pathlib import Path

import pytest

from splitseam import craft
from splitseam.engine import COLUMNS, Pipeline, column_label, matrix, matrix_targets, scan_pcap
from splitseam.match import Matcher
from splitseam.pcap import PcapFile, Record, dumps, read_pcap
from splitseam.rules import parse_rules
from splitseam.targets import TargetMap, load_targets

ROOT = Path(__file__).resolve().parent.parent
SET = ROOT / "examples" / "evasion-set"
TRUTH = json.loads((SET / "truth.json").read_text())


@pytest.fixture(scope="module")
def matcher():
    return Matcher(parse_rules((ROOT / "examples" / "rules.txt").read_text()))


@pytest.fixture(scope="module")
def targets():
    return load_targets(ROOT / "examples" / "targets.toml")


def test_example_set_shape():
    pcaps = sorted(SET.glob("*.pcap"))
    assert len(pcaps) == 12
    assert all(p.stat().st_size < 50_000 for p in pcaps)
    attacks = [c for c in TRUTH["captures"] if c["attack"]]
    assert len(attacks) == 6


def test_example_set_regenerates_byte_for_byte(tmp_path):
    craft.write_example_set(tmp_path, TRUTH["seed"])
    for committed in sorted(SET.iterdir()):
        assert (tmp_path / committed.name).read_bytes() == committed.read_bytes(), committed.name


def test_matrix_equals_truth(matcher):
    result = matrix(sorted(SET.glob("*.pcap")), matcher)
    assert len(result) == 12
    for entry in TRUTH["captures"]:
        row = result[entry["scenario"]]
        assert set(row) == {f"{layer}:{policy}" for layer, policy in COLUMNS}
        assert {col: sids for col, sids in row.items() if sids} == entry["expected"], entry


def test_scan_with_targets_gives_exactly_the_planted_alerts(matcher, targets):
    found = []
    for path in sorted(SET.glob("*.pcap")):
        for alert in scan_pcap(read_pcap(path), matcher, targets).alerts:
            found.append((path.stem, alert.sid, alert.dst))
    planted = [(c["scenario"], c["sid"], c["target"]) for c in TRUTH["captures"] if c["attack"]]
    assert sorted(found) == sorted(planted)
    assert len(found) == 6


def test_single_global_first_policy_misses_the_three_aimed_elsewhere(matcher):
    uniform = TargetMap.uniform("first", "first")
    found = [
        (a.sid, a.dst)
        for path in sorted(SET.glob("*.pcap"))
        for a in scan_pcap(read_pcap(path), matcher, uniform).alerts
    ]
    assert len(found) == 3
    assert {dst for _, dst in found} == {"10.0.0.30"}
    planted = [(c["sid"], c["target"]) for c in TRUTH["captures"] if c["attack"]]
    missed = sorted(set(planted) - set(found))
    assert [t for _, t in missed] == ["10.0.0.10", "10.0.0.20", "10.0.0.40"]


def test_alert_carries_the_target_policy(matcher, targets):
    result = scan_pcap(read_pcap(SET / "frag-overlap-linux.pcap"), matcher, targets)
    (alert,) = result.alerts
    assert (alert.proto, alert.policy, alert.dst, alert.dport) == (
        "udp",
        "linux",
        "10.0.0.10",
        9000,
    )
    assert result.frag_stats["linux"].conflicting_fragments == 3


def test_benign_retransmissions_are_counted_without_conflict():
    pipe = Pipeline(TargetMap())
    pipe.feed_pcap(read_pcap(SET / "retransmit-benign.pcap"))
    pipe.finish()
    client = next(f for f in pipe.streams.ordered() if f.key[3] == 80)
    assert client.stream.stats.retransmissions >= 5
    assert client.stream.stats.overlap_conflicts == 0


def test_identical_fragment_overlap_is_clean_under_every_policy():
    for policy in ("first", "last", "bsd", "linux"):
        pipe = Pipeline(TargetMap.uniform(policy, "first"))
        pipe.feed_pcap(read_pcap(SET / "frag-identical-overlap.pcap"))
        pipe.finish()
        (event,) = pipe.udp
        assert event.payload == b"GET /img-bin/phx\r\n\r\nend."
        assert pipe.frag_stats[policy].overlapping_fragments == 3
        assert pipe.frag_stats[policy].conflicting_fragments == 0


def test_conflicting_overlap_is_visible_in_stats():
    pipe = Pipeline(TargetMap.uniform("first", "first"))
    pipe.feed_pcap(read_pcap(SET / "frag-overlap-bsd.pcap"))
    pipe.finish()
    assert pipe.frag_stats["first"].conflicting_fragments >= 1


def test_flipped_header_byte_in_a_capture_is_skipped(matcher, targets):
    pcap = read_pcap(SET / "frag-overlap-first.pcap")
    hit = pcap.records[1]  # the offset-0 fragment: without it block 0 stays a hole
    damaged = bytearray(hit.data)
    damaged[14 + 8] ^= 0xFF  # TTL
    records = [
        pcap.records[0],
        Record(hit.ts_sec, hit.ts_frac, hit.orig_len, bytes(damaged)),
        *pcap.records[2:],
    ]
    result = scan_pcap(PcapFile(records=records, linktype=pcap.linktype), matcher, targets)
    assert result.stats.skipped_checksum == 1
    assert result.alerts == []  # a fragment is missing, so the datagram never completes
    assert [i.reason for i in result.incomplete] == ["end_of_capture"]


def test_incomplete_datagram_times_out_during_a_scan(matcher, targets):
    pcap = read_pcap(SET / "frag-overlap-first.pcap")
    lone = pcap.records[0]
    later = craft.Wire(lone.ts_sec + 31)
    later.emit(
        craft.ipv4_packet(
            "10.0.0.5", "10.0.0.30", 17, craft.udp_datagram("10.0.0.5", "10.0.0.30", 1, 2, b"x"), 99
        )
    )
    records = [lone, *later.records]
    result = scan_pcap(PcapFile(records=records, linktype=pcap.linktype), matcher, targets)
    assert [i.reason for i in result.incomplete] == ["timeout"]
    assert result.frag_stats["first"].evicted_timeout == 1


def test_matrix_keeps_captures_that_share_a_file_name(matcher, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    attack = tmp_path / "a" / "cap.pcap"
    clean = tmp_path / "b" / "cap.pcap"
    attack.write_bytes((SET / "frag-overlap-linux.pcap").read_bytes())
    clean.write_bytes((SET / "clean-dns.pcap").read_bytes())
    rows = matrix([attack, clean], matcher)
    assert sorted(rows) == [str(attack), str(clean)]
    assert rows[str(attack)]["frag:linux"] == [1000001]
    assert rows[str(clean)]["frag:linux"] == []
    assert sorted(matrix([attack], matcher)) == ["cap"]  # a unique stem stays the row name


def test_every_craft_scenario_is_deterministic():
    for name in craft.SCENARIOS:
        assert dumps(craft.build_capture(name, 3)) == dumps(craft.build_capture(name, 3))


def test_scenarios_without_an_attack_never_alert_and_attacks_alert_under_their_target(matcher):
    for name, scenario in craft.SCENARIOS.items():
        pcap = craft.build_capture(name, 3)
        alerting = {
            column_label(layer, policy): sorted(
                {a.sid for a in scan_pcap(pcap, matcher, matrix_targets(layer, policy)).alerts}
            )
            for layer, policy in COLUMNS
        }
        fired = {label for label, sids in alerting.items() if sids}
        if scenario.attack is None:
            assert fired == set(), name
        else:
            assert fired, name
