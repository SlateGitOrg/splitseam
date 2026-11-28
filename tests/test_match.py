import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from splitseam.match import AhoCorasick, Matcher, naive_search
from splitseam.rules import AddrSpec, RuleError, parse_content, parse_rule, parse_rules


def test_aho_corasick_overlapping_classic_set():
    patterns = [b"he", b"she", b"his", b"hers"]
    hits = AhoCorasick(patterns).search(b"ushers")
    assert sorted(hits) == [(0, 4), (1, 4), (3, 6)]  # he@4, she@4, hers@6
    assert sorted(hits) == sorted(naive_search(patterns, b"ushers"))


def test_aho_corasick_duplicates_and_rejects_empty():
    ac = AhoCorasick([b"ab", b"ab", b"b"])
    assert sorted(ac.search(b"xab")) == [(0, 3), (1, 3), (2, 3)]
    with pytest.raises(ValueError):
        AhoCorasick([b""])


@settings(max_examples=300, deadline=None, database=None)
@given(
    st.lists(
        st.binary(min_size=1, max_size=4).map(lambda b: bytes(x % 3 + 97 for x in b)),
        min_size=1,
        max_size=8,
    ),
    st.binary(max_size=80).map(lambda b: bytes(x % 3 + 97 for x in b)),
)
def test_prefilter_equals_naive_search(patterns, data):
    assert sorted(AhoCorasick(patterns).search(data)) == sorted(naive_search(patterns, data))


def rule(options: str, header: str = "alert tcp any any -> any any") -> object:
    return parse_rule(f"{header} ({options})")


def scan(r, data, proto="tcp", src="10.0.0.5", sport=40000, dst="10.0.0.10", dport=80):
    return Matcher([r]).scan(data, proto, src, sport, dst, dport)


def test_content_hex_escapes_and_literals():
    assert parse_content("A|42 43|D") == b"ABCD"
    assert parse_content(r"a\;b\"c\\") == b'a;b"c\\'
    assert parse_content("|0a 0d|") == b"\n\r"
    with pytest.raises(RuleError, match="bad hex"):
        parse_content("|0|")
    with pytest.raises(RuleError, match="unterminated"):
        parse_content("|41")


def test_depth_limits_the_search_window():
    r = rule('content:"evil"; depth:4; sid:1;')
    assert scan(r, b"evilxx") and not scan(r, b"xxevil")
    assert not scan(rule('content:"evil"; depth:5; sid:1;'), b"xxevil")


def test_offset_and_depth_form_a_window():
    r = rule('content:"evil"; offset:2; depth:4; sid:1;')
    assert [h.offset for h in scan(r, b"xxevil")] == [2]
    assert not scan(r, b"evilxx")  # starts before the offset
    assert not scan(r, b"xxxevil")  # ends beyond offset + depth


def test_nocase_is_per_content():
    assert scan(rule('content:"evil"; nocase; sid:1;'), b"an EvIl thing")
    assert not scan(rule('content:"evil"; sid:1;'), b"an EvIl thing")
    mixed = rule('content:"GET"; content:"phf"; nocase; sid:1;')
    assert scan(mixed, b"GET /PHF")
    assert not scan(mixed, b"get /PHF")


def test_all_contents_must_match_and_earliest_start_is_reported():
    r = rule('content:"b"; content:"zz"; sid:1;')
    assert not scan(r, b"abab")
    assert [h.offset for h in scan(r, b"abab zz")] == [1]


def test_header_filters_protocol_ports_and_networks():
    r = parse_rule('alert tcp 10.0.0.0/24 1024:65535 -> 10.0.0.10 80 (content:"x"; sid:1;)')
    assert scan(r, b"x")
    assert not scan(r, b"x", proto="udp")
    assert not scan(r, b"x", dport=81)
    assert not scan(r, b"x", sport=80)
    assert not scan(r, b"x", src="192.168.0.1")
    assert scan(parse_rule('alert ip any any -> any any (content:"x"; sid:2;)'), b"x", proto="udp")


def test_unsupported_keyword_is_named():
    with pytest.raises(RuleError, match="unsupported rule keyword 'flowbits'"):
        rule('content:"x"; flowbits:set,a; sid:1;')
    with pytest.raises(RuleError, match="unsupported rule keyword 'pcre'"):
        parse_rules('alert tcp any any -> any any (content:"x"; pcre:"/x/"; sid:1;)')


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('drop tcp any any -> any any (content:"x"; sid:1;)', "unsupported action"),
        ('alert icmp any any -> any any (content:"x"; sid:1;)', "unsupported protocol"),
        ('alert tcp any any <> any any (content:"x"; sid:1;)', "unsupported direction"),
        ('alert tcp !10.0.0.1 any -> any any (content:"x"; sid:1;)', "unsupported address"),
        ('alert tcp any [80,81] -> any any (content:"x"; sid:1;)', "unsupported port"),
        ('alert tcp any any -> any any (content:"x";)', "no sid"),
        ("alert tcp any any -> any any (sid:1;)", "at least one content"),
        ('alert tcp any any -> any any (nocase; content:"x"; sid:1;)', "without a preceding"),
        ('alert tcp any any -> any any (content:"x"; msg:"open; sid:1;)', "unterminated"),
    ],
)
def test_rule_errors(text, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(text)


def test_rule_file_handles_comments_quoted_semicolons_and_duplicates():
    rules = parse_rules(
        "# comment\n\n" + r'alert tcp any any -> any 80 (msg:"a; b"; content:"x\;y"; sid:5;)' + "\n"
    )
    assert rules[0].msg == "a; b" and rules[0].contents[0].pattern == b"x;y"
    dup = 'alert tcp any any -> any any (content:"x"; sid:1;)\n' * 2
    with pytest.raises(RuleError, match="line 2: duplicate sid 1"):
        parse_rules(dup)


def test_address_specs_accept_dotted_quads_and_integers_alike():
    spec = parse_rule('alert ip 10.0.0.0/24 any -> any any (content:"x"; sid:1;)').src
    assert isinstance(spec, AddrSpec)
    for ip in ("10.0.0.0", "10.0.0.77", "10.0.0.255"):
        assert spec.matches(ip) and spec.matches(
            int.from_bytes(bytes(map(int, ip.split("."))), "big")
        )
    assert not spec.matches("10.0.1.0") and not spec.matches(0x0A000100)
    assert not spec.matches("9.255.255.255")
