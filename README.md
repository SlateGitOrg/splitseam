# splitseam

[![CI](https://github.com/SlateGitOrg/splitseam/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/splitseam/actions/workflows/ci.yml)

![splitseam](assets/hero.png)

splitseam is a target-based reassembly engine for network intrusion detection. It reads pcap files, rebuilds IPv4 fragments and TCP streams under the overlap policy of the host each packet is addressed to, and runs a Suricata-like rule subset over the result. It ships a seeded fixture writer that produces captures in which the attack string is visible under exactly one policy, so you can check that a sensor inspects what the target host would see. It only reads and writes pcap files and never sends packets.

## The problem

Operating systems disagree about what to do when two IP fragments or two TCP segments cover the same byte (Ptacek and Newsham, 1998; Novak, 2005). An attacker who knows the target's stack sends overlapping pieces whose "winning" bytes spell the exploit only under that stack's policy. A sensor that reassembles with a different policy inspects a different byte stream than the victim and never sees the signature. The fix is to reassemble per destination host, with the policy of that host.

Fragment overlap policies in splitseam are per-byte ownership rules. Each byte belongs to the fragment that currently holds it; a new fragment covering the byte takes it over when:

| policy | new fragment takes an owned byte when |
|--------|----------------------------------------|
| `first` | never (existing data wins) |
| `last` | always (new data wins) |
| `bsd` | its offset is lower than the owner's |
| `linux` | its offset is lower than or equal to the owner's |

TCP streams support `first` and `last`, applied per byte of the stream.

## How it works

```mermaid
flowchart LR
    P[pcap frames] --> D[decode<br/>Ethernet, 802.1Q, IPv4, TCP, UDP]
    D --> T{target map<br/>destination host to policy}
    T --> F[fragment reassembly<br/>first / last / bsd / linux]
    T --> S[TCP stream reassembly<br/>first / last]
    F --> AC[Aho-Corasick prefilter]
    S --> AC
    AC --> V[rule verification<br/>nocase, offset, depth]
    V --> A[alerts]
    C[craft<br/>seeded evasion captures] --> P
    C --> G[truth.json]
    G -. compared with .-> A
```

Decoding is bounds-checked and verifies the IPv4 header checksum; packets that fail are counted and skipped. Fragments are keyed by (src, dst, proto, id), held under a timeout on an injected clock, and capped per datagram. A complete datagram is released after it has been quiet for one second so that late overlapping fragments are still applied under the policy. TCP streams are tracked per direction with sequence arithmetic modulo 2^32, out-of-order buffering, retransmission de-duplication, gap reporting and a per-flow memory cap. All content patterns from all rules go into one Aho-Corasick automaton; each hit is then verified against the original bytes, case rules and the `offset`/`depth` window.

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"   # CI installs the versions pinned in uv.lock with `uv sync --locked --extra dev`

# Write the evasion set (12 captures plus truth.json) and run the policy matrix on it
splitseam craft --example-set .tmp/evasion-set
splitseam matrix examples/evasion-set/*.pcap --rules examples/rules.txt

# Scan with a per-host target map
splitseam scan examples/evasion-set/*.pcap --rules examples/rules.txt --targets examples/targets.toml

# Rebuild one flow under a chosen policy (fragments: first|last|bsd|linux; TCP: first|last)
splitseam reassemble examples/evasion-set/frag-overlap-linux.pcap \
    --flow "10.0.0.5:59610-10.0.0.10:9000" --policy linux

# One scenario on its own
splitseam craft --list
splitseam craft --scenario frag-overlap-linux --out .tmp/x.pcap
```

Target map (`examples/targets.toml`): the longest matching CIDR wins and omitted keys fall back to `[defaults]`.

```toml
[defaults]
fragments = "first"
tcp = "first"

[targets."10.0.0.10/32"]
fragments = "linux"
```

Rule subset: `alert tcp|udp|ip <src> <sport> -> <dst> <dport> (msg; content with |hex| escapes; nocase; offset; depth; sid;)`. Addresses are `any`, an IPv4 address or a CIDR; ports are `any`, a number or `lo:hi`. Any other keyword makes the parser stop and name it.

## Example output

All fixture data is synthetic and seeded. The example set has six planted attacks aimed at four hosts (10.0.0.10 fragments `linux`, 10.0.0.20 fragments `bsd`, 10.0.0.30 fragments and TCP `first`, 10.0.0.40 TCP `last`), plus clean HTTP and DNS traffic, identical-byte retransmissions, identical-byte fragment overlaps and a flow whose ISN is 0xFFFFFF00.

`splitseam matrix examples/evasion-set/*.pcap --rules examples/rules.txt` runs each capture under six global policies, one layer at a time (the other layer is switched off). Rows are named by file stem (by full path when two captures share a stem). Cells are the sids that alert. Each attack alerts under one column, its target's:

```
capture                 frag:first  frag:last  frag:bsd  frag:linux  tcp:first  tcp:last
clean-dns               -           -          -         -           -          -
clean-http-a            -           -          -         -           -          -
clean-http-b            -           -          -         -           -          -
frag-identical-overlap  -           -          -         -           -          -
frag-overlap-bsd        -           -          1000001   -           -          -
frag-overlap-first      1000001     -          -         -           -          -
frag-overlap-linux      -           -          -         1000001     -          -
isn-wrap                -           -          -         -           -          -
retransmit-benign       -           -          -         -           -          -
tcp-overlap-first-hex   -           -          -         -           1000003    -
tcp-overlap-first       -           -          -         -           1000002    -
tcp-overlap-last        -           -          -         -           -          1000002
```

`splitseam scan` with `examples/targets.toml` on the six attack captures finds all six, each under its own target's policy:

```
frag-overlap-linux.pcap: 1 alert(s)
  ALERT sid=1000001 udp 10.0.0.5:59610 -> 10.0.0.10:9000 policy=linux offset=4 msg='phf probe in UDP datagram'
  packets=4 skipped=0 (bad checksum 0) flows=0 gap_flows=0 incomplete_datagrams=0
frag-overlap-bsd.pcap: 1 alert(s)
  ALERT sid=1000001 udp 10.0.0.5:38565 -> 10.0.0.20:9000 policy=bsd offset=4 msg='phf probe in UDP datagram'
  packets=4 skipped=0 (bad checksum 0) flows=0 gap_flows=0 incomplete_datagrams=0
frag-overlap-first.pcap: 1 alert(s)
  ALERT sid=1000001 udp 10.0.0.5:36431 -> 10.0.0.30:9000 policy=first offset=4 msg='phf probe in UDP datagram'
  packets=4 skipped=0 (bad checksum 0) flows=0 gap_flows=0 incomplete_datagrams=0
tcp-overlap-first.pcap: 1 alert(s)
  ALERT sid=1000002 tcp 10.0.0.5:37189 -> 10.0.0.30:80 policy=first offset=4 msg='phf CGI probe'
  packets=13 skipped=0 (bad checksum 0) flows=2 gap_flows=0 incomplete_datagrams=0
tcp-overlap-last.pcap: 1 alert(s)
  ALERT sid=1000002 tcp 10.0.0.5:55834 -> 10.0.0.40:80 policy=last offset=4 msg='phf CGI probe'
  packets=13 skipped=0 (bad checksum 0) flows=2 gap_flows=0 incomplete_datagrams=0
tcp-overlap-first-hex.pcap: 1 alert(s)
  ALERT sid=1000003 tcp 10.0.0.5:59165 -> 10.0.0.30:80 policy=first offset=48 msg='shellcode marker in request'
  packets=13 skipped=0 (bad checksum 0) flows=2 gap_flows=0 incomplete_datagrams=0
```

With a single global `first` policy for both layers, the same set alerts only for the three attacks aimed at 10.0.0.30. The ones aimed at .10, .20 and .40 pass unseen.

`splitseam reassemble` shows the policy dependence directly. The same four fragments, rebuilt as the Linux host would and as a `first` sensor would:

```
udp 10.0.0.5:59610 -> 10.0.0.10:9000 fragments policy=linux bytes=24
000000  47 45 54 20 2f 63 67 69 2d 62 69 6e 2f 70 68 66  GET /cgi-bin/phf
000010  0d 0a 0d 0a 65 6e 64 2e                          ....end.
udp 10.0.0.5:59610 -> 10.0.0.10:9000 fragments policy=first bytes=24
000000  47 45 54 20 2f 69 6d 67 2d 62 69 6e 2f 70 68 78  GET /img-bin/phx
000010  0d 0a 0d 0a 65 6e 64 2e                          ....end.
```

## Design decisions

- **Per-byte ownership instead of per-fragment rules.** Each byte records the offset of the fragment that owns it, so partial overlaps, three-way overlaps and equal offsets all follow from one comparison. A fragment that overlaps nothing is copied in one slice; one that overlaps existing data takes a Python loop per byte, which is acceptable for an analysis tool because datagrams are at most 64 KiB and capped at 64 fragments. A fragment that would end past the byte cap is dropped on its own (counted as `oversize`) and does not discard a datagram already being built under the same key.
- **Hold complete datagrams briefly.** The hand layout used in the tests and fixtures delivers its last overlapping fragment after the datagram is already complete. Releasing instantly would turn that fragment into an orphan datagram, so a datagram is released after a one-second quiet period (`settle`) or at end of capture. A real host may deliver earlier; the setting trades fidelity for catching late overlaps.
- **TCP policy applies to the whole retained stream.** A `last` policy can replace bytes that were already contiguous, because the sensor inspects the finished stream, not a socket buffer. Only the contiguous prefix is matched; bytes after a gap are kept but not delivered, and the gap is reported. Without a SYN (a mid-stream pickup) the first data segment seen is a provisional origin, and a later segment with a lower sequence number moves it back while the stream still fits the memory cap; with a SYN the origin is fixed.
- **A SYN starts a new connection on a used 4-tuple.** If the earlier stream was reset or closed, or the stream has carried no data yet and the SYN carries a different ISN (port reuse), the earlier connection is kept and inspected on its own and the new one gets a fresh stream; a SYN with the same ISN is a retransmission, and a SYN with a different ISN inside an open stream that already has data is ignored and counted in `late_syn` (a live target does not restart the connection, and splitting would hide a pattern spanning it). Without this, a reused tuple would be dropped as "after reset" or measured against the old base. `scan` prints `tcp: reused_tuples=N after_reset=N late_syn=N` whenever any is non-zero (and the same counts in `--json`); `reassemble` lists every connection on the flow. Data that follows a RST without a new SYN is still not inspected, and is counted in `after_reset`.
- **Matrix varies one layer at a time.** TCP has two policies and fragments have four, so a single "policy" column cannot cover both. Each column enables one policy on one layer and turns the other layer off, which makes "alerts under exactly one policy" a precise statement.
- **Case-folded prefilter, exact verification.** The automaton searches a lower-cased payload for lower-cased patterns, so `nocase` costs nothing. Case-sensitive contents, `offset` and `depth` are checked against the original bytes afterwards.
- **Everything deterministic.** Time comes from capture timestamps through an injected clock, fixtures come from seeded generators, and every sort that feeds output has a unique key, so the committed example set regenerates byte for byte (a test checks it).

## Testing

```bash
GITHUB_ACTIONS=true CI=true COLUMNS=80 pytest -q
```

123 tests pass. They include hand-traced layouts for every fragment policy, a Hypothesis property (200 cases each) that identical-byte overlaps with random segmentation, reordering and duplication rebuild the payload under every policy for fragments and for TCP, a differential test of the Aho-Corasick prefilter against naive search (including the `he`, `she`, `his`, `hers` set on `ushers`), byte-identical pcap round trips for all four magic and byte-order variants, and end-to-end checks that the matrix on the committed set equals `truth.json`.

## Project layout

```
src/splitseam/
  pcap.py      classic pcap reader and writer
  decode.py    Ethernet, 802.1Q, IPv4, TCP, UDP decoders
  frag.py      IPv4 fragment reassembly and overlap policies
  stream.py    TCP stream reassembly
  targets.py   TOML target map
  rules.py     rule parser
  match.py     Aho-Corasick prefilter and rule verification
  engine.py    pipeline, scan and matrix
  craft.py     seeded evasion fixtures and ground truth
  cli.py       command line interface
examples/
  rules.txt  targets.toml  evasion-set/ (12 pcaps and truth.json)
tests/
```

## License

MIT
