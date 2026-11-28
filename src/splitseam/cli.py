"""Command line interface."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from splitseam import __version__, craft, frag, stream
from splitseam.engine import COLUMNS, Alert, Pipeline, column_label, matrix, scan_pcap
from splitseam.match import Matcher
from splitseam.pcap import PcapError, read_pcap
from splitseam.rules import RuleError, parse_rules
from splitseam.targets import TargetMap, TargetsError, load_targets

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Target-based reassembly of IPv4 fragments and TCP streams for IDS testing.",
)
out = Console(highlight=False, soft_wrap=True)
err = Console(stderr=True, highlight=False, soft_wrap=True)

RulesOpt = Annotated[Path, typer.Option("--rules", help="Rule file.", exists=True, dir_okay=False)]


def say(text: str, style: str | None = None) -> None:
    out.print(text, style=style, markup=False)


def fail(message: str, code: int = 2) -> typer.Exit:
    err.print(f"error: {message}", style="red", markup=False)
    return typer.Exit(code)


def _load_matcher(path: Path) -> Matcher:
    try:
        return Matcher(parse_rules(path.read_text(encoding="utf-8")))
    except RuleError as exc:
        raise fail(f"{path}: {exc}") from exc


def _read(path: Path):
    try:
        return read_pcap(path)
    except (PcapError, OSError) as exc:
        raise fail(f"{path}: {exc}") from exc


def _alert_line(a: Alert) -> str:
    return (
        f"ALERT sid={a.sid} {a.proto} {a.src}:{a.sport} -> {a.dst}:{a.dport} "
        f"policy={a.policy or 'none'} offset={a.offset} msg={a.msg!r}"
    )


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[bool, typer.Option("--version", help="Print the version.")] = False,
) -> None:
    if version:
        say(f"splitseam {__version__}")
        raise typer.Exit()


@app.command()
def scan(
    captures: Annotated[list[Path], typer.Argument(help="pcap files.", exists=True)],
    rules: RulesOpt,
    targets: Annotated[Path | None, typer.Option("--targets", help="TOML target map.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON instead of text.")] = False,
) -> None:
    """Reassemble each capture per target and report rule alerts."""
    matcher = _load_matcher(rules)
    try:
        tmap = load_targets(targets) if targets else TargetMap()
    except (TargetsError, OSError) as exc:
        raise fail(f"{targets}: {exc}") from exc
    report = []
    for path in captures:
        result = scan_pcap(_read(path), matcher, tmap)
        report.append((path, result))
    if as_json:
        doc = [
            {
                "capture": p.name,
                "alerts": [a.__dict__ for a in r.alerts],
                "packets": r.stats.packets,
                "skipped_checksum": r.stats.skipped_checksum,
                "flows": r.flows,
                "reused_tuples": r.reused_tuples,
                "after_reset": r.after_reset,
                "late_syn": r.late_syn,
                "incomplete": [i.reason for i in r.incomplete],
            }
            for p, r in report
        ]
        say(json.dumps(doc, indent=2, sort_keys=True))
        return
    for path, result in report:
        s = result.stats
        say(f"{path.name}: {len(result.alerts)} alert(s)")
        for alert in result.alerts:
            say("  " + _alert_line(alert), style="bold red")
        skipped = s.skipped_checksum + s.skipped_truncated + s.skipped_non_ipv4 + s.skipped_other
        say(
            f"  packets={s.packets} skipped={skipped} (bad checksum {s.skipped_checksum}) "
            f"flows={result.flows} gap_flows={result.gap_flows} "
            f"incomplete_datagrams={len(result.incomplete)}"
        )
        if result.reused_tuples or result.after_reset or result.late_syn:
            say(
                f"  tcp: reused_tuples={result.reused_tuples} "
                f"after_reset={result.after_reset} late_syn={result.late_syn}"
            )
        for inc in result.incomplete:
            say(f"  incomplete {inc.key[0]} -> {inc.key[1]} id={inc.key[3]}: {inc.reason}")


def _parse_flow(text: str) -> tuple[str, int, str, int]:
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):(\d+)-(\d+\.\d+\.\d+\.\d+):(\d+)", text.strip())
    if not m:
        raise fail(f"flow must look like 10.0.0.5:40000-10.0.0.10:80, got {text!r}")
    return m[1], int(m[2]), m[3], int(m[4])


def hexdump(data: bytes) -> list[str]:
    lines = []
    for pos in range(0, len(data), 16):
        chunk = data[pos : pos + 16]
        hexes = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{pos:06x}  {hexes}  {text}")
    return lines


@app.command()
def reassemble(
    capture: Annotated[Path, typer.Argument(help="pcap file.", exists=True)],
    flow: Annotated[str, typer.Option("--flow", help="SRC:PORT-DST:PORT, direction as sent.")],
    policy: Annotated[
        str, typer.Option("--policy", help=f"Fragment policy: {', '.join(frag.POLICIES)}.")
    ] = "first",
    tcp_policy: Annotated[
        str, typer.Option("--tcp-policy", help=f"TCP policy: {', '.join(stream.POLICIES)}.")
    ] = "first",
) -> None:
    """Show the bytes one flow reassembles to under the chosen policies."""
    if policy not in frag.POLICIES:
        raise fail(f"unknown fragment policy {policy!r}")
    if tcp_policy not in stream.POLICIES:
        raise fail(f"unknown tcp policy {tcp_policy!r}")
    key = _parse_flow(flow)
    pipe = Pipeline(TargetMap.uniform(fragments=policy, tcp=tcp_policy))
    pipe.feed_pcap(_read(capture))
    pipe.finish()
    src, sport, dst, dport = key
    found = False
    tcp_flows = [f for f in pipe.streams.ordered() if f.key == key]
    for tcp_flow in tcp_flows:
        found = True
        st = tcp_flow.stream
        data = st.data()
        conn = (
            f" connection={tcp_flow.connection + 1}/{len(tcp_flows)}" if len(tcp_flows) > 1 else ""
        )
        say(
            f"tcp {src}:{sport} -> {dst}:{dport}{conn} policy={st.policy} bytes={len(data)} "
            f"state={st.state} gaps={st.gaps()} retransmissions={st.stats.retransmissions} "
            f"overlap_conflicts={st.stats.overlap_conflicts} after_reset={st.stats.after_reset}"
        )
        for line in hexdump(data):
            say(line)
    for ev in pipe.udp:
        if (ev.src, ev.sport, ev.dst, ev.dport) == key:
            found = True
            via = f"fragments policy={ev.policy}" if ev.policy else "unfragmented"
            say(f"udp {src}:{sport} -> {dst}:{dport} {via} bytes={len(ev.payload)}")
            for line in hexdump(ev.payload):
                say(line)
    if not found:
        raise fail(f"no flow {flow} in {capture}")


@app.command(name="matrix")
def matrix_cmd(
    captures: Annotated[list[Path], typer.Argument(help="pcap files.", exists=True)],
    rules: RulesOpt,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON instead of a table.")] = False,
) -> None:
    """Alerts per capture under each global policy (one layer on at a time)."""
    result = matrix(captures, _load_matcher(rules))
    if as_json:
        say(json.dumps(result, indent=2, sort_keys=True))
        return
    labels = [column_label(layer, policy) for layer, policy in COLUMNS]
    width = max([len("capture"), *(len(n) for n in result)])
    say("  ".join(["capture".ljust(width), *(label.ljust(len(label)) for label in labels)]))
    for name, row in result.items():
        cells = []
        for label in labels:
            sids = row[label]
            cells.append((",".join(map(str, sids)) if sids else "-").ljust(len(label)))
        say("  ".join([name.ljust(width), *cells]).rstrip())


@app.command(name="craft")
def craft_cmd(
    scenario: Annotated[str | None, typer.Option("--scenario", help="Scenario name.")] = None,
    out_path: Annotated[Path | None, typer.Option("--out", help="Output pcap path.")] = None,
    example_set: Annotated[
        Path | None, typer.Option("--example-set", help="Write every scenario and truth.json here.")
    ] = None,
    seed: Annotated[int, typer.Option("--seed", help="Fixture seed.")] = 1,
    list_only: Annotated[bool, typer.Option("--list", help="List scenarios.")] = False,
) -> None:
    """Write fixture captures with planted evasions."""
    if list_only:
        for name, sc in craft.SCENARIOS.items():
            atk = sc.attack
            tag = f"{atk.layer}:{atk.policy} sid={atk.sid}" if atk else "clean"
            say(f"{name:<24} {sc.target:<10} {tag:<26} {sc.summary}")
        return
    if example_set is not None:
        for path in craft.write_example_set(example_set, seed):
            say(f"wrote {path}")
        return
    if scenario is None or out_path is None:
        raise fail("give --scenario and --out, or --example-set DIR, or --list")
    try:
        capture = craft.build_capture(scenario, seed)
    except KeyError as exc:
        raise fail(str(exc.args[0])) from exc
    from splitseam.pcap import write_pcap

    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_pcap(out_path, capture)
    say(f"wrote {out_path} ({len(capture.records)} packets)")
