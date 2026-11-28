import json
from pathlib import Path

import pytest
from helpers import clean, reuse_capture
from typer.testing import CliRunner

from splitseam import __version__
from splitseam.cli import app

ROOT = Path(__file__).resolve().parent.parent
SET = ROOT / "examples" / "evasion-set"
RULES = str(ROOT / "examples" / "rules.txt")
TARGETS = str(ROOT / "examples" / "targets.toml")
runner = CliRunner()


def run(*args):
    result = runner.invoke(app, [str(a) for a in args])
    return result.exit_code, clean(result.output)


def test_version():
    assert run("--version") == (0, f"splitseam {__version__}")


def test_scan_reports_the_planted_alert():
    code, out = run("scan", SET / "frag-overlap-bsd.pcap", "--rules", RULES, "--targets", TARGETS)
    assert code == 0
    assert "frag-overlap-bsd.pcap: 1 alert(s)" in out
    assert "ALERT sid=1000001 udp" in out and "-> 10.0.0.20:9000 policy=bsd offset=4" in out


def test_scan_without_targets_uses_first_everywhere():
    code, out = run("scan", SET / "tcp-overlap-last.pcap", "--rules", RULES)
    assert code == 0 and "0 alert(s)" in out


def test_scan_json():
    code, out = run("scan", SET / "tcp-overlap-first.pcap", "--rules", RULES, "--json")
    doc = json.loads(out)
    assert code == 0 and doc[0]["alerts"][0]["sid"] == 1000002


def test_matrix_table_has_one_cell_per_attack():
    code, out = run("matrix", *sorted(SET.glob("*.pcap")), "--rules", RULES)
    assert code == 0
    assert out.startswith("capture frag:first frag:last frag:bsd frag:linux tcp:first tcp:last")
    assert "frag-overlap-linux - - - 1000001 - -" in out
    assert "tcp-overlap-last - - - - - 1000002" in out
    assert "clean-dns - - - - - -" in out


def test_reassemble_shows_the_policy_dependent_bytes():
    pcap = SET / "frag-overlap-linux.pcap"
    from splitseam.pcap import read_pcap

    first = read_pcap(pcap).records[1].data  # the offset-0 fragment carries the UDP header
    sport = int.from_bytes(first[34:36], "big")
    flow = f"10.0.0.5:{sport}-10.0.0.10:9000"
    code, linux = run("reassemble", pcap, "--flow", flow, "--policy", "linux")
    assert code == 0 and "fragments policy=linux bytes=24" in linux and "GET /cgi-bin/phf" in linux
    code, first_out = run("reassemble", pcap, "--flow", flow, "--policy", "first")
    assert code == 0 and "GET /img-bin/phx" in first_out and "phf" not in first_out


def test_reassemble_tcp_flow_policy():
    from splitseam.pcap import read_pcap

    pcap = SET / "tcp-overlap-last.pcap"
    syn = read_pcap(pcap).records[0].data
    sport = int.from_bytes(syn[34:36], "big")
    flow = f"10.0.0.5:{sport}-10.0.0.40:80"
    code, last = run("reassemble", pcap, "--flow", flow, "--tcp-policy", "last")
    assert code == 0 and "state=closed" in last and "overlap_conflicts=1" in last
    assert "/cgi-bin/phf" in last
    _, first = run("reassemble", pcap, "--flow", flow, "--tcp-policy", "first")
    assert "/cgi-bin/php" in first


def test_reassemble_errors():
    pcap = SET / "clean-dns.pcap"
    assert run("reassemble", pcap, "--flow", "nonsense")[0] == 2
    code, out = run("reassemble", pcap, "--flow", "1.1.1.1:1-2.2.2.2:2")
    assert code == 2 and "no flow" in out
    code, out = run("reassemble", pcap, "--flow", "1.1.1.1:1-2.2.2.2:2", "--policy", "windows")
    assert code == 2 and "unknown fragment policy" in out


def test_craft_single_scenario_and_listing(tmp_path):
    out_file = tmp_path / "x.pcap"
    code, out = run("craft", "--scenario", "frag-overlap-linux", "--out", out_file)
    assert code == 0 and "4 packets" in out
    assert out_file.read_bytes() == (SET / "frag-overlap-linux.pcap").read_bytes()
    code, listing = run("craft", "--list")
    assert code == 0 and "frag-overlap-bsd 10.0.0.20 frag:bsd sid=1000001" in listing
    assert run("craft", "--scenario", "nope", "--out", out_file)[0] == 2
    assert run("craft")[0] == 2


def test_unsupported_rule_keyword_is_reported_with_its_name(tmp_path):
    bad = tmp_path / "bad.rules"
    bad.write_text('alert tcp any any -> any any (content:"x"; flowbits:set,a; sid:1;)\n')
    code, out = run("scan", SET / "clean-dns.pcap", "--rules", bad)
    assert code == 2 and "unsupported rule keyword 'flowbits'" in out and "line 1" in out


def test_bad_pcap_and_targets_are_reported(tmp_path):
    junk = tmp_path / "junk.pcap"
    junk.write_bytes(b"\x00" * 40)
    code, out = run("scan", junk, "--rules", RULES)
    assert code == 2 and "bad pcap magic" in out
    targets = tmp_path / "t.toml"
    targets.write_text('[defaults]\nfragments = "windows"\n')
    code, out = run("scan", SET / "clean-dns.pcap", "--rules", RULES, "--targets", targets)
    assert code == 2 and "unknown fragment policy" in out


@pytest.mark.parametrize("flow", ["10.0.0.5:1-10.0.0.10", "a:b-c:d"])
def test_flow_syntax_is_validated(flow):
    assert run("reassemble", SET / "clean-dns.pcap", "--flow", flow)[0] == 2


def test_scan_reports_tuple_reuse(tmp_path):
    from splitseam.pcap import write_pcap

    cap = tmp_path / "reuse.pcap"
    rules = tmp_path / "r.txt"
    write_pcap(cap, reuse_capture())
    rules.write_text('alert tcp any any -> any 80 (msg:"phf"; content:"/cgi-bin/phf"; sid:1;)\n')
    result = runner.invoke(app, ["scan", str(cap), "--rules", str(rules)])
    assert result.exit_code == 0
    out = clean(result.output)
    assert "reused_tuples=1" in out and "sid=1" in out
