import pytest

from splitseam.targets import TargetMap, TargetPolicy, TargetsError, parse_targets

TOML = """
[defaults]
fragments = "last"

[targets."10.0.0.0/24"]
fragments = "bsd"
tcp = "last"

[targets."10.0.0.10/32"]
fragments = "linux"
"""


def test_lookup_uses_longest_prefix_and_inherits_defaults():
    tm = parse_targets(TOML)
    assert tm.lookup("10.0.0.10") == TargetPolicy("linux", "first")  # tcp from [defaults]
    assert tm.lookup("10.0.0.77") == TargetPolicy("bsd", "last")
    assert tm.lookup("192.0.2.1") == TargetPolicy("last", "first")


def test_uniform_map_can_switch_a_layer_off():
    tm = TargetMap.uniform(fragments="linux", tcp=None)
    assert tm.lookup("1.2.3.4") == TargetPolicy("linux", None)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[defaults]\nfragments = "windows"', "unknown fragment policy"),
        ('[defaults]\ntcp = "bsd"', "unknown tcp policy"),
        ('[targets."10.0.0.1/32"]\nspeed = 1', "unknown key 'speed'"),
        ('[targets."not-a-cidr"]\ntcp = "first"', "bad CIDR"),
        ("[hosts]\n", "unknown section"),
        ("[defaults\n", "invalid TOML"),
        ("targets = 1", "must be a table"),
        ('targets = "10.0.0.1/32"', "must be a table"),
        ("defaults = 1", "must be a table"),
    ],
)
def test_invalid_maps_are_rejected(text, message):
    with pytest.raises(TargetsError, match=message):
        parse_targets(text)
