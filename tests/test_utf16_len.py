"""utf16_len: the cap is counted in UTF-16 code units, never fewer than the
front door counts.

The front door validates with zod's `.max()`, which counts UTF-16 code units
(a JS `String.length`) or code points, by zod version. Python's `len()` counts
code points, and every character outside the BMP is two code units and one
code point. A cap measured in code points would be looser than a front door
that counts code units, for emoji and for anything else astral.

A lone surrogate such as `"\\ud800"` is valid JSON, the front door accepts it,
and Python counts it as one code point. A plain `encode("utf-16-le")` raises
UnicodeEncodeError on it. The call sits outside the handler's guard, so a
raise would crash the hop before it answers, and the chain would end without
its verdict. `surrogatepass` lets the count complete.

Two hops carry this function, and they must agree, or the two caps mean
different things.
"""
import pytest

HOPS = ["egress", "permissions"]


@pytest.fixture
def hop(request):
    return request.getfixturevalue(request.param)


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_ascii_counts_one_unit_per_character(hop):
    assert hop.utf16_len("") == 0
    assert hop.utf16_len("abc") == 3
    assert hop.utf16_len("a" * 4000) == 4000


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_a_bmp_character_counts_once(hop):
    """Accented and CJK text is one unit each, the same as Python's len()."""
    assert hop.utf16_len("\u00e9") == 1
    assert hop.utf16_len("\u65e5\u672c\u8a9e") == 3


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_an_astral_character_counts_as_two_code_units(hop):
    """A code-point count would say 1 and be wrong by half.

    An emoji is one code point and a surrogate pair in UTF-16, two code
    units. A cap of 4000 measured with len() would admit up to 8000 units.
    """
    assert hop.utf16_len("\U0001F600") == 2
    assert hop.utf16_len("\U0001D11E") == 2
    assert hop.utf16_len("\U0001F600" * 10) == 20
    # The result must differ from the code-point count, or the test would
    # pass against a len() implementation and pin nothing.
    assert hop.utf16_len("\U0001F600") != len("\U0001F600")


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_a_lone_surrogate_is_counted_rather_than_crashing_the_hop(hop):
    """Valid JSON, accepted by the front door, and fatal to this hop if
    the length is taken without `surrogatepass`."""
    assert hop.utf16_len("\ud800") == 1
    assert hop.utf16_len("a\ud800b") == 3
    assert hop.utf16_len("\udfff") == 1


def test_the_two_hops_agree(egress, permissions):
    """A cap is only a cap if both ends of it measure the same way."""
    for sample in ("", "abc", "\u00e9", "\U0001F600", "\ud800", "a\ud800\U0001F600"):
        assert egress.utf16_len(sample) == permissions.utf16_len(sample), sample
