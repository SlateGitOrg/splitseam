import pytest
from helpers import FakeClock, fragment
from hypothesis import given, settings
from hypothesis import strategies as st

from splitseam.frag import POLICIES, Fragment, FragmentReassembler, takes_over

BLOCKS = {
    name: (name + "......").encode()[:8]
    for name in ("a2", "b1", "c1", "b2", "c3", "d3", "b5", "c5")
}


def hand_layout():
    """Fa offset 1 (b1 c1); Fb offset 0 (a2 b2); Fc offset 2 (c3 d3, last); Fe offset 1 (b5 c5)."""
    b = BLOCKS
    return [
        fragment(1, True, b["b1"] + b["c1"]),
        fragment(0, True, b["a2"] + b["b2"]),
        fragment(2, False, b["c3"] + b["d3"]),
        fragment(1, True, b["b5"] + b["c5"]),
    ]


def reassemble(policy, frags, **kwargs):
    clock = FakeClock()
    r = FragmentReassembler(policy, clock, **kwargs)
    for f in frags:
        r.add(f)
    return r, r.flush()


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("first", ["a2", "b1", "c1", "d3"]),
        ("last", ["a2", "b5", "c5", "d3"]),
        ("bsd", ["a2", "b2", "c1", "d3"]),
        ("linux", ["a2", "b2", "c5", "d3"]),
    ],
)
def test_hand_traced_layout(policy, expected):
    _, out = reassemble(policy, hand_layout())
    assert len(out) == 1
    assert out[0].payload == b"".join(BLOCKS[n] for n in expected)
    assert out[0].conflicting and out[0].fragments == 4


def test_equal_offset_tie_is_the_only_difference_between_bsd_and_linux():
    b = BLOCKS
    frags = [
        fragment(0, True, b["a2"]),
        fragment(1, True, b"X" * 16),
        fragment(1, True, b"Y" * 8),  # same offset, shorter: owns the first of the two blocks
        fragment(3, False, b["d3"]),
    ]
    expected = {
        "first": b"X" * 8,
        "last": b"Y" * 8,
        "bsd": b"X" * 8,
        "linux": b"Y" * 8,
    }
    for policy, block in expected.items():
        _, out = reassemble(policy, frags)
        assert out[0].payload == b["a2"] + block + b"X" * 8 + b["d3"], policy


def test_takes_over_table():
    assert [takes_over("first", 0, 8), takes_over("last", 8, 0)] == [False, True]
    assert [takes_over("bsd", 0, 8), takes_over("bsd", 8, 8), takes_over("bsd", 16, 8)] == [
        True,
        False,
        False,
    ]
    assert [takes_over("linux", 0, 8), takes_over("linux", 8, 8), takes_over("linux", 16, 8)] == [
        True,
        True,
        False,
    ]
    with pytest.raises(ValueError):
        takes_over("windows", 0, 0)


def test_settle_holds_a_complete_datagram_for_late_overlaps():
    clock = FakeClock()
    r = FragmentReassembler("last", clock, settle=1.0)
    frags = hand_layout()
    for f in frags[:3]:
        r.add(f)  # complete after the third fragment
    clock.now = 0.5
    assert r.poll() == []
    r.add(frags[3])  # late overlap still applied
    clock.now = 1.4
    assert r.poll() == []
    clock.now = 1.5
    (datagram,) = r.poll()
    assert datagram.payload == b"".join(BLOCKS[n] for n in ("a2", "b5", "c5", "d3"))
    assert datagram.ts == 1.5


def test_incomplete_datagram_is_evicted_after_30_seconds_and_reported():
    clock = FakeClock()
    r = FragmentReassembler("first", clock)
    r.add(fragment(0, True, b"A" * 16))
    clock.now = 29.9
    r.poll()
    assert r.incomplete == []
    clock.now = 30.0
    r.poll()
    assert r.stats.evicted_timeout == 1
    (report,) = r.incomplete
    assert report.reason == "timeout" and report.bytes_received == 16 and report.fragments == 1
    assert report.key == ("10.0.0.5", "10.0.0.10", 17, 7)
    assert r.flush() == []


def test_fragment_cap_evicts_with_a_counter():
    r = FragmentReassembler("first", FakeClock(), max_fragments=3)
    for i in range(4):
        r.add(fragment(i, True, b"Z" * 8))
    assert r.stats.evicted_fragment_cap == 1
    assert r.incomplete[0].reason == "fragment_cap"
    assert r.flush() == []


def test_an_oversize_fragment_does_not_discard_a_half_built_datagram():
    r = FragmentReassembler("first", FakeClock(), max_bytes=64)
    r.add(fragment(0, True, b"A" * 8))
    r.add(fragment(7, False, b"Q" * 16))  # same key, ends at 72 > 64: dropped alone
    assert r.stats.evicted_oversize == 1
    assert [(i.reason, i.fragments) for i in r.incomplete] == [("oversize", 1)]
    r.add(fragment(1, False, b"B" * 8))
    (datagram,) = r.flush()
    assert datagram.payload == b"A" * 8 + b"B" * 8
    assert datagram.fragments == 2


def test_byte_cap_and_malformed_fragments():
    r = FragmentReassembler("first", FakeClock(), max_bytes=64)
    r.add(fragment(7, False, b"Q" * 16))  # ends at 72 > 64
    assert r.stats.evicted_oversize == 1
    r.add(fragment(0, True, b"short"))  # non-last fragment not a multiple of 8
    r.add(fragment(0, True, b""))
    assert r.stats.bad_fragments == 2
    assert r.flush() == []


def test_datagram_cap_evicts_the_oldest():
    clock = FakeClock()
    r = FragmentReassembler("first", clock, max_datagrams=2)
    for ident in (1, 2, 3):
        clock.now += 1
        r.add(fragment(0, True, b"A" * 8, ident=ident))
    assert r.stats.evicted_datagram_cap == 1
    assert r.incomplete[0].key[3] == 1


def test_late_fragment_after_release_starts_an_orphan_that_flush_reports():
    clock = FakeClock()
    r = FragmentReassembler("first", clock, settle=0.0)
    for f in hand_layout()[:3]:
        r.add(f)
    assert len(r.poll()) == 1
    r.add(hand_layout()[3])
    assert r.flush() == []
    assert r.incomplete[-1].reason == "end_of_capture" and r.stats.unfinished_at_end == 1


def test_conflicting_tail_is_counted_and_first_total_kept():
    _, out = reassemble(
        "first",
        [
            fragment(0, True, b"A" * 8),
            fragment(1, False, b"B" * 8),
            fragment(1, False, b"C" * 16),
        ],
    )
    assert out[0].payload == b"A" * 8 + b"B" * 8


def segmentations():
    @st.composite
    def build(draw):
        n_blocks = draw(st.integers(1, 12))
        tail = draw(st.integers(1, 8))
        total = (n_blocks - 1) * 8 + tail
        payload = draw(st.binary(min_size=total, max_size=total))
        cuts = sorted({0, n_blocks, *draw(st.lists(st.integers(0, n_blocks), max_size=n_blocks))})
        spans = list(zip(cuts, cuts[1:], strict=False))
        extras = draw(
            st.lists(
                st.tuples(st.integers(0, n_blocks - 1), st.integers(1, 6)),
                max_size=8,
            )
        )
        spans += [(s, min(s + w, n_blocks)) for s, w in extras]
        spans += draw(st.lists(st.sampled_from(spans), max_size=5))  # duplicates
        spans = draw(st.permutations(spans))
        frags = [
            Fragment(
                "10.0.0.5",
                "10.0.0.10",
                17,
                9,
                s * 8,
                e < n_blocks,
                payload[s * 8 : min(e * 8, total)],
            )
            for s, e in spans
        ]
        return payload, frags

    return build()


@settings(max_examples=200, deadline=None, database=None)
@given(segmentations())
def test_identical_overlaps_rebuild_the_payload_under_every_policy(case):
    payload, frags = case
    for policy in POLICIES:
        _, out = reassemble(policy, frags)
        assert len(out) == 1, policy
        assert out[0].payload == payload, policy
        assert not out[0].conflicting
