"""The MAX_NORMALIZED backstop, and which of its two branches can fire.

`decide()` refuses a message whose NFKC-normalized form is longer than
the ceiling MAX_NORMALIZED, and no legitimate request reaches that branch.
Permissions caps the prompt at MAX_PROMPT UTF-16 units, the worst NFKC
expansion in Unicode is 18x, and the product is far below the ceiling. The
carried-text branch later in `decide()` can be reached, because carried text
is not bounded until after that check.

The message branch stays as a backstop, as layers/wrapper.py states where
MAX_NORMALIZED is defined: the cap sits above the largest normalized form a
request can reach and refuses anything larger. A hop does not assume that the
hop above it ran, so an upstream cap is no reason to remove a downstream
bound.

These tests pin the arithmetic that keeps the claim true. Raising MAX_PROMPT
or MAX_CARRIED until 18 times it reaches MAX_NORMALIZED, or lowering
MAX_NORMALIZED below that, makes one of them fail and calls for a decision;
MAX_PROMPT itself is held to README's figure by
test_the_first_gate_caps_the_prompt_at_the_figure_readme_states. Without them a guard could become dead code, or could start
refusing legitimate requests, with no test noticing.
"""
import unicodedata

import pytest


#: The character with the worst NFKC expansion in Unicode. The first test
#: measures its expansion.
WORST_CASE_CHAR = "\ufdfa"


def test_the_18x_expansion_the_comments_rely_on_is_real():
    """Measure the constant the other tests here multiply by.

    Hand-typing 18 would make every assertion below depend on a number no
    command produced.
    """
    expanded = unicodedata.normalize("NFKC", WORST_CASE_CHAR)
    assert len(expanded) == 18, (
        f"U+FDFA normalizes to {len(expanded)} characters, not 18; the "
        "ceiling arithmetic in layers/wrapper.py is written around 18x")


def worst_expansion():
    return len(unicodedata.normalize("NFKC", WORST_CASE_CHAR))


def test_no_character_expands_further_than_the_worst_case_one():
    """The 18x premise holds for every code point this Python's Unicode has."""
    longest = max(range(0x110000), key=lambda c: 0 if 0xD800 <= c <= 0xDFFF
                  else len(unicodedata.normalize("NFKC", chr(c))))
    assert chr(longest) == WORST_CASE_CHAR, (
        f"U+{longest:04X} expands to {len(unicodedata.normalize('NFKC', chr(longest)))} "
        f"characters on Unicode {unicodedata.unidata_version}")


def test_the_first_gate_caps_the_prompt_at_the_figure_readme_states(permissions):
    import re
    from pathlib import Path
    repo = Path(__file__).resolve().parents[1]
    row = re.search(r"^\| Prompt length \| ([\d,]+) UTF-16 code units at the first gate",
                    (repo / "README.md").read_text(encoding="utf-8"), re.M)
    assert row, "README's Prompt length row is not in a form this test reads"
    assert permissions.MAX_PROMPT == int(row.group(1).replace(",", ""))
    assert "MAX_PROMPT_CHARS" not in (repo / "compose.yml").read_text(encoding="utf-8"), (
        "compose.yml sets the cap, so the figure in the wrapper is not the one that runs")


def test_the_message_branch_is_a_backstop_and_cannot_fire_legitimately(
        layers, permissions):
    """MAX_PROMPT x 18 must stay below MAX_NORMALIZED.

    A failure means a request that every documented ceiling permits can reach
    the message-path refusal, so a legitimate prompt can be denied as
    `normalized_text_too_large_to_screen`. That calls for a decision by a
    person, not a number adjusted until the test is green.
    """
    worst = permissions.MAX_PROMPT * worst_expansion()
    assert worst < layers.MAX_NORMALIZED, (
        f"a prompt at MAX_PROMPT={permissions.MAX_PROMPT} can normalize to "
        f"{worst}, which reaches MAX_NORMALIZED={layers.MAX_NORMALIZED}: the "
        "message-path refusal is no longer unreachable and a legal request "
        "can now be refused")


def test_the_carried_branch_keeps_its_headroom(layers):
    """MAX_CARRIED x 18 must also stay below MAX_NORMALIZED.

    Carried text is measured against MAX_NORMALIZED before MAX_CARRIED, so
    carried text the carried cap allows must never meet this cap first. The
    test computes that from the constants.
    """
    worst = layers.MAX_CARRIED * worst_expansion()
    assert worst < layers.MAX_NORMALIZED, (
        f"carried text at MAX_CARRIED={layers.MAX_CARRIED} normalizes to "
        f"{worst}, at or above MAX_NORMALIZED={layers.MAX_NORMALIZED}")
    headroom = layers.MAX_NORMALIZED / worst
    assert headroom >= 1.5, (
        f"the backstop has only {headroom:.2f}x of headroom over the largest "
        "legitimate carried text; the backstop needs at least 1.5x")


def test_an_input_past_the_ceiling_normalizes_past_it(layers):
    """The ceiling is measured on the normalized form, not on the raw text.

    The input is far shorter than MAX_NORMALIZED and its NFKC form is longer,
    in the component's form and in the stricter one alike, so a measure of
    the raw text, or a form without NFKC, would miss it. The refusals that
    compare against it are run in tests/test_layers_refusals.py.
    """
    oversize = "\ufdfa" * (layers.MAX_NORMALIZED // 18 + 1)
    assert len(oversize) < layers.MAX_NORMALIZED
    for form in (layers._as_the_regex_sees_it, layers._as_the_component_sees_it, layers._as_the_model_sees_it):
        assert len(form(oversize)) > layers.MAX_NORMALIZED, (
            f"{form.__name__} does not normalize the text, so the ceiling is measured on the raw text")
