import pytest
from helpers import reuse_capture
from hypothesis import given, settings
from hypothesis import strategies as st

from splitseam import craft
from splitseam.decode import ACK, FIN, RST, SYN, TCP
from splitseam.engine import Pipeline
from splitseam.stream import DirectionStream, StreamTable
from splitseam.targets import TargetMap


def make(policy="first", isn=1000, **kwargs):
    s = DirectionStream(policy, **kwargs)
    s.add(isn, b"", syn=True)
    return s


def test_isn_wrap_reassembles_exactly():
    payload = bytes(i % 251 for i in range(600))
    isn = 0xFFFFFF00
    s = make(isn=isn)
    for i in range(0, 600, 100):
        s.add((isn + 1 + i) & 0xFFFFFFFF, payload[i : i + 100])
    assert s.data() == payload and s.gaps() == []


def test_wrapped_flow_from_the_example_capture():
    pcap = craft.build_capture("isn-wrap")
    pipe = Pipeline(TargetMap())
    pipe.feed_pcap(pcap)
    pipe.finish()
    expected = craft.isn_wrap_payload(craft.scenario_rng("isn-wrap", 1))
    client = next(f for f in pipe.streams.ordered() if f.key[3] == 8080)
    assert len(expected) == 600
    assert client.stream.data() == expected
    assert client.stream.state == "closed"


def test_out_of_order_buffering_and_gap_report():
    s = make()
    s.add(1001, b"AAAAA")
    s.add(1011, b"CCCCC")
    assert s.data() == b"AAAAA"
    assert s.gaps() == [(5, 10)]
    s.add(1006, b"BBBBB")
    assert s.data() == b"AAAAABBBBBCCCCC" and s.gaps() == []


def test_identical_retransmission_is_deduplicated_and_counted():
    s = make()
    s.add(1001, b"hello")
    s.add(1001, b"hello")
    s.add(1003, b"llo")
    assert s.data() == b"hello"
    assert s.stats.retransmissions == 2 and s.stats.overlap_conflicts == 0


@pytest.mark.parametrize(
    ("policy", "expected"), [("first", b"aaXXXXYYbb"), ("last", b"aaXXYYYYbb")]
)
def test_overlap_policies_per_byte(policy, expected):
    # Hand trace: positions 0-5 are aaXXXX; the second segment covers 4-9 with YYYYbb.
    s = make(policy)
    s.add(1001, b"aaXXXX")
    s.add(1005, b"YYYYbb")
    assert s.data() == expected
    assert s.stats.overlap_conflicts == 1 and s.stats.overlaps == 1


def test_overlap_with_identical_bytes_is_not_a_conflict():
    s = make("last")
    s.add(1001, b"abcdef")
    s.add(1004, b"defghi")
    assert s.data() == b"abcdefghi"
    assert s.stats.overlaps == 1 and s.stats.overlap_conflicts == 0


def test_fin_closes_only_when_contiguous():
    s = make()
    s.add(1001, b"abc")
    s.add(1007, b"", fin=True)  # FIN after a 3-byte hole
    assert s.state == "open" and s.gaps() == [(3, 6)]
    s.add(1004, b"def")
    assert s.state == "closed" and s.data() == b"abcdef"


def test_rst_stops_the_stream():
    s = make()
    s.add(1001, b"abc")
    s.add(1004, b"", rst=True)
    s.add(1004, b"late")
    assert s.state == "reset" and s.data() == b"abc" and s.stats.after_reset == 1


def test_memory_cap_truncates_and_counts():
    s = make(max_bytes=10)
    s.add(1001, b"A" * 8)
    s.add(1009, b"B" * 8)  # positions 8-15: only 8-9 fit
    s.add(1100, b"C")  # position 99: dropped
    assert s.data() == b"A" * 8 + b"BB"
    assert s.stats.capped == 2


def test_data_before_the_stream_start_is_trimmed_or_dropped():
    s = make()
    s.add(995, b"xxxxxxxxxx")  # positions -6..3: bytes 6-9 of the segment land at 0-3
    assert s.data() == b"xxxx"
    s.add(900, b"old")
    assert s.stats.before_start == 1


def test_mid_stream_pickup_uses_the_first_data_segment_as_origin():
    s = DirectionStream("first")
    s.add(5000, b"")  # a bare ACK sets nothing
    s.add(5000, b"abc")
    s.add(5003, b"def")
    assert s.base == 5000 and s.data() == b"abcdef"


def test_mid_stream_pickup_moves_the_origin_back_for_a_reordered_earlier_segment():
    s = DirectionStream("first")
    s.add(5003, b"def")
    s.add(5000, b"abc")  # arrives later but sits before the provisional origin
    assert s.base == 5000 and s.data() == b"abcdef" and s.stats.before_start == 0
    s.add(5006, b"ghi", fin=True)
    assert s.data() == b"abcdefghi" and s.state == "closed"


def test_mid_stream_pickup_moves_the_origin_with_a_gap_and_a_fin_already_seen():
    s = DirectionStream("first")
    s.add(5010, b"tail", fin=True)
    s.add(5000, b"head")
    assert s.gaps() == [(4, 10)]
    s.add(5004, b"-mid--")
    assert s.data() == b"head-mid--tail" and s.state == "closed"


def test_mid_stream_origin_does_not_move_past_the_memory_cap_or_after_a_syn():
    s = DirectionStream("first", max_bytes=8)
    s.add(5000, b"abcdef")
    s.add(4990, b"zz")  # 10 bytes behind: would need 16 > 8
    assert s.base == 5000 and s.stats.before_start == 1 and s.data() == b"abcdef"
    t = make()
    t.add(900, b"old")
    assert t.base == 1001 and t.stats.before_start == 1


def test_stream_table_keeps_directions_apart_and_honours_target_policy():
    table = StreamTable(lambda dst: {"10.0.0.10": "last"}.get(dst))
    seg = TCP(40000, 80, 100, 0, ACK, 0, b"hi")
    table.feed(1.0, "10.0.0.5", "10.0.0.10", seg)
    table.feed(2.0, "10.0.0.5", "10.0.0.99", seg)
    assert table.ignored_segments == 1
    (flow,) = table.ordered()
    assert flow.stream.policy == "last" and flow.first_ts == 1.0


def tcp_cases():
    @st.composite
    def build(draw):
        total = draw(st.integers(1, 200))
        payload = draw(st.binary(min_size=total, max_size=total))
        isn = draw(st.one_of(st.integers(0, 0xFFFFFFFF), st.integers(0xFFFFFF00, 0xFFFFFFFF)))
        cuts = sorted({0, total, *draw(st.lists(st.integers(0, total), max_size=10))})
        spans = list(zip(cuts, cuts[1:], strict=False))
        extras = draw(
            st.lists(st.tuples(st.integers(0, total - 1), st.integers(1, 60)), max_size=8)
        )
        spans += [(s, min(s + w, total)) for s, w in extras]
        spans += draw(st.lists(st.sampled_from(spans), max_size=5))
        spans = draw(st.permutations(spans))
        return payload, isn, spans

    return build()


@settings(max_examples=200, deadline=None, database=None)
@given(tcp_cases())
def test_identical_overlaps_rebuild_the_payload_under_both_policies(case):
    payload, isn, spans = case
    for policy in ("first", "last"):
        s = make(policy, isn=isn)
        for start, end in spans:
            s.add((isn + 1 + start) & 0xFFFFFFFF, payload[start:end])
        assert s.data() == payload, policy
        assert s.gaps() == []
        assert s.stats.overlap_conflicts == 0


def _seg(seq, payload=b"", flags=ACK):
    return TCP(40000, 80, seq, 0, flags, 0, payload)


def _feed(table, *segs):
    for i, seg in enumerate(segs):
        table.feed(float(i), "10.0.0.5", "10.0.0.10", seg)


def test_syn_after_fin_starts_a_new_connection():
    t = StreamTable(lambda dst: "first")
    _feed(
        t,
        _seg(100, flags=SYN),
        _seg(101, b"GET /one", ACK),
        _seg(109, flags=FIN | ACK),
        _seg(5000, flags=SYN),
        _seg(5001, b"GET /two", ACK),
    )
    first, second = t.ordered()
    assert first.stream.data() == b"GET /one" and first.stream.state == "closed"
    assert second.stream.data() == b"GET /two" and second.connection == 1
    assert t.reused == 1 and t.total("after_reset") == 0


def test_syn_after_rst_starts_a_new_connection():
    t = StreamTable(lambda dst: "first")
    _feed(t, _seg(100, flags=SYN), _seg(101, b"abc"), _seg(104, flags=RST), _seg(900, flags=SYN))
    _feed(t, _seg(901, b"xyz"))
    first, second = t.ordered()
    assert first.stream.state == "reset" and first.stream.data() == b"abc"
    assert second.stream.data() == b"xyz"


def test_syn_with_new_isn_before_any_data_is_port_reuse():
    t = StreamTable(lambda dst: "first")
    _feed(t, _seg(100, flags=SYN), _seg(7000, flags=SYN), _seg(7001, b"new"))
    first, second = t.ordered()
    assert first.stream.data() == b"" and second.stream.data() == b"new"


def test_mid_stream_syn_with_new_isn_does_not_split_the_stream():
    t = StreamTable(lambda dst: "first")
    _feed(
        t,
        _seg(100, flags=SYN),
        _seg(101, b"GET /cgi-bin/"),
        _seg(5000, flags=SYN),
        _seg(114, b"phf HTTP"),
    )
    (only,) = t.ordered()
    assert only.stream.data() == b"GET /cgi-bin/phf HTTP"
    assert t.reused == 0 and t.total("late_syn") == 1


def test_syn_retransmission_with_same_isn_is_the_same_connection():
    t = StreamTable(lambda dst: "first")
    _feed(t, _seg(100, flags=SYN), _seg(100, flags=SYN), _seg(101, b"abc"))
    (only,) = t.ordered()
    assert only.stream.data() == b"abc" and t.reused == 0


def test_scan_inspects_a_reused_tuple_and_reports_it():
    from splitseam.engine import scan_pcap
    from splitseam.match import Matcher
    from splitseam.rules import parse_rules

    rules = parse_rules('alert tcp any any -> any 80 (msg:"phf"; content:"/cgi-bin/phf"; sid:1;)')
    result = scan_pcap(reuse_capture(), Matcher(rules), TargetMap())
    assert [a.sid for a in result.alerts] == [1]
    assert result.flows == 2 and result.reused_tuples == 1
