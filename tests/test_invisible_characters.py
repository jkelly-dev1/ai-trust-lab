"""_strip_invisible: an identifier is scanned as it will be read downstream.

`4111 1111 1111 1111` split as `4\\u200b1\\u200b1\\u200b1...` is the same
number to everything downstream and a different string to a naive scan.
Unicode category Cf ("format") is the invisible-but-present class that trick
uses: zero-width space, zero-width joiner and non-joiner, the left-to-right
and right-to-left marks, and the soft hyphen.

These tests name the category and not a list of characters, because a
hand-listed set of code points goes stale when Unicode adds one. They pin
that the function removes Cf and only Cf.
"""
import unicodedata

import pytest

# Cf characters that actually turn up in this kind of payload.
CF = ["\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u00ad", "\ufeff"]


def test_every_format_character_is_removed(egress):
    # Read from the interpreter's Unicode tables, which a newer Python changes.
    every_cf = "".join(chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf")
    assert egress._strip_invisible("a" + every_cf + "b") == "ab"


@pytest.mark.parametrize("ch", CF)
def test_a_split_identifier_reads_as_the_identifier(egress, ch):
    # The premise is asserted where it is relied on. A standalone "these
    # samples are Cf" test would pin a property of Unicode and not of this
    # repository. Here it keeps the case honest: if a sample stopped being Cf,
    # the test would be asserting something other than its name.
    assert unicodedata.category(ch) == "Cf", repr(ch)
    card = "4111111111111111"
    split = ch.join(card)
    assert split != card                       # the premise of the attack
    assert egress._strip_invisible(split) == card


def test_ordinary_text_is_untouched(egress):
    """Including whitespace, which is not Cf and must survive.

    Stripping whitespace here would change the text the next hop is handed,
    and this function is on the path of what gets sent.
    """
    for sample in ("hello world", "a\tb\nc", "   ", "\u00e9\u65e5\u672c\u8a9e\U0001F600", ""):
        assert egress._strip_invisible(sample) == sample


def test_only_format_characters_are_removed(egress):
    """A control, private-use, unassigned or space character is not Cf and is
    not this function's business."""
    for ch in ("\x00", "\x1b", "\ue000", "\U000f0000", "\u0378", " ", "\u3000",
               "\u0301", "\u2028", "\u2029", "\ud800"):
        assert unicodedata.category(ch) != "Cf"
        assert egress._strip_invisible("a%sb" % ch) == "a%sb" % ch, hex(ord(ch))


def test_the_result_contains_no_cf_at_all(egress):
    """Asserted over the output, so a partial strip cannot pass.

    Checking only that the known samples are gone would let an implementation
    that removed a hand-listed subset look correct.
    """
    messy = "4\u200b1\u00ad1\ufeff1\u200c2\u200d3\u200e4\u200f5"
    out = egress._strip_invisible(messy)
    assert out == "41112345"
    assert not [c for c in out if unicodedata.category(c) == "Cf"]


@pytest.mark.parametrize("text", [
    "4111\u200b1111\u2060 1111\ufeff1111", "a\u00adb", "\U000e0041x\U000e007f", "card\u202e 4242",
    "\u2800 1\u303f2", "\u0661\u0662\u200d3", "plain text",
])
def test_the_traced_strips_keep_what_the_plain_strips_keep(egress, text):
    traced = egress._Traced.of(text)
    assert egress._t_strip_invisible(traced).text == egress._strip_invisible(text)
    assert egress._t_strip_for_detection(traced).text == egress._strip_for_detection(text)
