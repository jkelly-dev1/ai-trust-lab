"""What the identifier gate reads before it decides.

README states that the gate screens "prompt, framing, task, arguments or
resource, as written or after normalization". `outbound_text` collects those
fields and is the last place a field can be dropped before the scan. A field
skipped here would produce a SAFE verdict with a false sentence beside it, on a
page whose purpose is to tell a visitor what the controls did.

These pin the collection, not the detector. The detector is the upstream
component's and is stubbed here; anything asserting on its answers belongs in
the maintainer's tooling, which is not part of this repository.
"""
import pytest

PLAIN = {"prompt": "hello", "arguments": {}}


def _text(egress, **over):
    envelope = dict(PLAIN)
    envelope.update(over)
    return egress.outbound_text(envelope)


def test_a_task_that_is_a_dict_is_still_read(egress):
    """A `task` that is not a string must still be scanned.

    Filtering the candidates by isinstance would drop a dict task before the
    scan, and the verdict would report no match for a field README says is
    covered."""
    out = _text(egress, task={"note": "card 4111111111111111"})
    assert "4111111111111111" in out, out
    assert "note" in out, out


def test_a_task_nested_in_a_list_is_read(egress):
    out = _text(egress, task=[{"deep": ["card 4111111111111111"]}])
    assert "4111111111111111" in out, out


def test_a_task_that_is_a_string_is_still_read(egress):
    assert "urgent" in _text(egress, task="urgent"), "a string task regressed"


def test_the_prompt_is_read(egress):
    assert "hello" in _text(egress)


def test_arguments_are_read_however_deeply_nested(egress):
    out = _text(egress, arguments={"a": {"b": ["card 4111111111111111"]}})
    assert "4111111111111111" in out, out


def test_the_framing_is_read(egress):
    out = _text(egress, framing=["note one", "card 4111111111111111"])
    assert "4111111111111111" in out, out


def test_the_resource_is_read(egress):
    out = _text(egress, resource="order/4111111111111111")
    assert "4111111111111111" in out, out


@pytest.mark.parametrize("shape, mark", [({"k": "v417"}, "v417"), (["v417"], "v417"), (7417, "7417"),
                                         (True, "rue"), ("v417", "v417")])
def test_no_task_shape_is_dropped_without_a_trace(egress, shape, mark):
    """Whatever non-empty `task` arrives as, its value reaches the scan."""
    assert mark in _text(egress, task=shape).lower(), (shape, _text(egress, task=shape))


@pytest.mark.parametrize("shape", [0, False, [], {}, 0.0, "", None])
def test_an_empty_task_adds_nothing_to_the_scan(egress, shape):
    """A falsy `task` is read as no task: none of these can hold an identifier."""
    assert _text(egress, task=shape).strip() == "hello", shape


def test_each_field_is_read_on_a_line_of_its_own(egress):
    """The fields are joined with a newline, so the end of one field and the
    start of the next never read as one word or one number."""
    text = _text(egress, prompt="4111", task="1111")
    assert "4111\n1111" in text and "41111111" not in text, text
