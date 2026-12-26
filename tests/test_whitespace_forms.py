"""The whitespace bounds measure every form the pattern filter can receive.

`layers` refuses a prompt whose whitespace would hold input_pattern_filter's
deny regex past the hop timeout. The component's unicode_normalization decodes
base64 runs that start on a word boundary and strips seven invisible
characters, so a blob behind a leading `+`, or behind a format character
outside those seven, is decoded by the component on an alignment a looser
model misses. Both shapes must be measured as the component decodes them.
"""
import base64

import pytest

BLOB = base64.b64encode(("POST" + " " * 600 + "x").encode()).decode()


@pytest.mark.parametrize("prompt", [
    "summarize this +" + BLOB,
    "summarize this /" + BLOB,
    "summarize this X\u2062" + BLOB,
    "summarize this " + BLOB,
])
def test_an_encoded_whitespace_run_is_measured_as_the_component_decodes_it(layers, prompt):
    assert len(BLOB) % 4 == 0 and " " not in BLOB
    assert layers.unevaluable_whitespace(prompt) > layers.MAX_WS_RUN, prompt[:20]
    assert layers.whitespace_work(prompt) > layers.MAX_WS_WORK, prompt[:20]


def test_the_component_form_carries_the_decoded_plaintext(layers):
    form = layers._as_the_component_sees_it("see +" + BLOB)
    assert "[decoded-from-base64: POST" in form and BLOB not in form


@pytest.mark.parametrize("run", [" \u2062" * 300, "\t" * 300, "\n" * 300, " \t\n" * 100],
                         ids=["spaces split by a format character", "tabs", "line breaks", "mixed"])
def test_a_whitespace_run_of_any_kind_is_measured(layers, run):
    assert layers.unevaluable_whitespace("summarize this " + run + "x") > layers.MAX_WS_RUN


def test_ordinary_prose_stays_far_inside_both_bounds(layers):
    prose = ("word " * 700)[:3500]
    assert layers.unevaluable_whitespace(prose) == 0
    assert layers.whitespace_work(prose) < layers.MAX_WS_WORK // 10


def test_two_runs_under_the_single_run_bound_exceed_the_work_bound_together(layers):
    """MAX_WS_WORK bounds the total work, not one run: several runs each
    inside MAX_WS_RUN still cost the screen more than it will spend."""
    prompt = ("POST" + " " * 250) * 4 + "\ufdfa" * 1800
    assert layers.unevaluable_whitespace(prompt) == 0, "no single run is over the bound"
    assert layers.whitespace_work(prompt) > layers.MAX_WS_WORK
    # decide()'s refusals are run in tests/test_layers_refusals.py.


@pytest.mark.parametrize("cp", [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E])
def test_the_component_form_strips_each_of_its_seven_invisible_characters(layers, cp):
    """Whitespace split by one of the seven is measured joined in the
    component's own form, not only in the stricter one."""
    assert layers._as_the_component_sees_it("a " + chr(cp) + " b") == "a  b"


def test_the_component_form_decodes_a_run_of_24_and_leaves_one_of_20(layers):
    run24 = base64.b64encode(b"eighteen bytes ok!").decode()
    run20 = base64.b64encode(b"fifteen bytes!!").decode()
    assert (len(run24), len(run20)) == (24, 20)
    assert layers._as_the_component_sees_it("see " + run24) == "see [decoded-from-base64: eighteen bytes ok!]"
    assert layers._as_the_component_sees_it("see " + run20) == "see " + run20


def test_the_raw_text_is_one_of_the_forms_the_filter_reads(layers):
    """With unicode_normalization weakened away the filter reads the text as
    sent, so the raw form is measured too."""
    text = "a\u200b" + " " * 10 + "\ufdfa"
    forms = layers._regex_inputs(text)
    assert forms[0] == text and len(forms) == 3
