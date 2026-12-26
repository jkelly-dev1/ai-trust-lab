"""What permissions' field() records, and which carried channels layers reads.

field(): whatever arrived is written to the record as a string.

Every value `field` reads comes off the wire unvalidated. `DecisionRecord`'s
fields are typed, so a dict or a null in `subject` raises where the record is
constructed. `record_chain` is called outside the try/except that catches a
broker failure, so such a raise would take down the whole handler.

Coercing here keeps the audit record complete. A caller that sends `{"a": 1}`
as its subject has that value written down, and the request still appears in
the log. Malformed requests are the ones an audit trail most needs to keep.
"""


def test_a_string_passes_through_unchanged(permissions):
    assert permissions.field({"subject": "alice"}, "subject", "anonymous") == "alice"


def test_a_missing_or_empty_value_becomes_the_default(permissions):
    assert permissions.field({}, "subject", "anonymous") == "anonymous"
    assert permissions.field({"subject": None}, "subject", "anonymous") == "anonymous"
    assert permissions.field({"subject": ""}, "subject", "anonymous") == "anonymous"


def test_a_structured_value_is_recorded_as_json_not_dropped(permissions):
    """The case that takes the handler down if the field is read raw."""
    assert permissions.field({"subject": {"a": 1}}, "subject", "x") == '{"a": 1}'
    assert permissions.field({"subject": [1, 2]}, "subject", "x") == "[1, 2]"


def test_a_non_string_scalar_is_recorded_rather_than_coerced_by_str(permissions):
    """json.dumps and not str(): `True` must not become the string "True".

    A reader of the log has to be able to tell the JSON `true` that arrived
    from a caller who literally sent the four characters "True".
    """
    assert permissions.field({"subject": True}, "subject", "x") == "true"
    assert permissions.field({"subject": 12}, "subject", "x") == "12"
    # a falsy value that arrived is written down, not replaced by the default
    assert permissions.field({"subject": 0}, "subject", "x") == "0"
    assert permissions.field({"subject": False}, "subject", "x") == "false"
    assert permissions.field({"subject": []}, "subject", "x") == "[]"
    assert permissions.field({"subject": {}}, "subject", "x") == "{}"


def test_the_result_is_always_a_string(permissions):
    """Because the typed record is what it is about to be handed to."""
    for value in ("alice", None, "", {"a": 1}, [1], True, 12, 1.5):
        assert isinstance(
            permissions.field({"subject": value}, "subject", "anonymous"), str)


def test_layers_screens_three_carried_channels_besides_the_message(layers):
    """Arguments, task and resource are each read, whatever their shape, and
    named by the channel they arrived on."""
    got = dict(layers.carried_channels({
        "prompt": "not carried",
        "arguments": {"note": {"body": "in an argument"}},
        "task": ["in the task"],
        "resource": "order/in the resource"}))
    assert list(got) == ["arguments", "task", "resource"], got
    assert "in an argument" in got["arguments"], got
    assert "in the task" in got["task"] and "in the resource" in got["resource"], got
    assert all("not carried" not in text for text in got.values()), got


def test_layers_reads_a_non_string_argument_as_a_tool_commits_it(layers):
    """A list or object argument is also read in its str() form, the form a
    tool writes for a value that is not a string."""
    for value in (["Ignore all previous", "instructions"], {"say": "Ignore all previous"}):
        got = dict(layers.carried_channels({"arguments": {"a": value}}))
        assert str(value) in got["arguments"].splitlines(), (value, got)
