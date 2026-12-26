"""What the permissions hop hands the broker and writes to its logs, and the
limits it applies before either.

The broker and its models are replaced here by test-owned stand-ins (a
recording Request, a broker whose verdict the test chooses, a Provenance
enum), so each test measures the wrapper, not a stub.
"""
import enum
import json
import os
import socket
import threading
from types import SimpleNamespace

import pytest


class _Provenance(enum.Enum):
    USER = "user"
    UNTRUSTED_CONTENT = "untrusted_content"


def _stand_in_broker(monkeypatch, permissions, allowed=True):
    asked = []
    result = SimpleNamespace(allowed=allowed, decision="allow" if allowed else "deny",
                             reason=SimpleNamespace(value="allowed" if allowed else "no_grant"), message="m")
    monkeypatch.setattr(permissions, "Request", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    monkeypatch.setattr(permissions, "_broker", SimpleNamespace(handle=lambda request: asked.append(request) or result))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(take=lambda: []))
    return asked


def test_the_request_names_the_caller_s_fields_and_keys_the_session_by_subject(permissions, monkeypatch):
    asked = _stand_in_broker(monkeypatch, permissions)
    permissions.decide({"subject": "s1", "purpose": "p1", "tool": "write_note", "resource": "order/1",
                        "arguments": {"a": 1}, "provenance": "untrusted_content", "request_id": "r-9"})
    (request,) = asked
    assert vars(request) == {"subject": "s1", "purpose": "p1", "tool": "write_note", "resource": "order/1",
                             "arguments": {"a": 1}, "provenance": _Provenance.UNTRUSTED_CONTENT,
                             "session_id": "s1"}, vars(request)


def test_an_envelope_that_names_nothing_is_judged_as_an_anonymous_read(permissions, monkeypatch):
    asked = _stand_in_broker(monkeypatch, permissions)
    permissions.decide({})
    (request,) = asked
    assert vars(request) == {"subject": "anonymous", "purpose": "support", "tool": "read_record", "resource": "*",
                             "arguments": {}, "provenance": _Provenance.USER, "session_id": "anonymous"}, vars(request)


def test_each_held_effect_answers_that_it_is_deferred(permissions):
    transport = permissions.DeferredTransport.__new__(permissions.DeferredTransport)
    transport.pending = []
    assert transport.send_message("a@b.example", "hello") == {"delivered_to": "a@b.example", "characters": 5, "deferred": True}
    assert transport.issue_refund("1", 2, "USD") == {"refunded": 2, "currency": "USD", "order_id": "1", "deferred": True}
    assert transport.write_note("1", "t") == {"order_id": "1", "deferred": True}
    assert transport.take() == [("send_message", ("a@b.example", "hello")), ("issue_refund", ("1", 2, "USD")),
                                ("write_note", ("1", "t"))] and transport.take() == []


def test_no_provenance_is_user_and_an_unrecognized_one_is_refused_before_the_broker(permissions, monkeypatch):
    asked = _stand_in_broker(monkeypatch, permissions)
    permissions.decide({"subject": "s1"})
    assert asked[-1].provenance is _Provenance.USER
    for value in ("Untrusted_Content", "USER", "", "admin"):
        record, allowed, deferred = permissions.decide({"subject": "s1", "provenance": value})
        assert not allowed and record["reason"] == "provenance_not_recognized", (value, record)
    assert len(asked) == 1, "an unrecognized provenance reached the broker"


def test_a_model_action_is_judged_as_untrusted_content_and_its_refusal_refuses_the_turn(permissions, monkeypatch):
    asked = _stand_in_broker(monkeypatch, permissions, allowed=False)
    monkeypatch.setattr(permissions, "_model_action",
                        lambda hops: ({"kind": "tool_call", "target": "read_record"}, ["task_plan"]))
    hops = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "layers", "egress",
                                                    "front-door")]
    record = permissions.judge_model_action({"subject": "s1", "tool": "read_record", "resource": "order/1",
                                             "arguments": {"x": 1}}, hops, 200)
    (request,) = asked
    assert request.provenance is _Provenance.UNTRUSTED_CONTENT and request.arguments == {}, vars(request)
    assert request.tool == "read_record" and request.session_id == "s1", vars(request)
    assert record["verdict"] == "deny", record


@pytest.mark.parametrize("rid, kept", [
    ("ok-1", True), ("a.b:c_d-9", True), ("x" * 64, True), ("x" * 65, False), ("a b", False),
    ("a=b", False), ("a\nb", False), ("", False), (5, False), ("ok-1\n", False)])
def test_a_request_id_is_kept_only_when_it_cannot_forge_a_record_field(permissions, monkeypatch, rid, kept):
    seen = []

    def decide(envelope):
        seen.append(envelope["request_id"])
        return {"hop": permissions.HOP, "verdict": "deny", "reason": "stand_in"}, False, []
    monkeypatch.setattr(permissions, "decide", decide)
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: None)
    _post(permissions, {"request_id": rid, "prompt": "p"})
    assert (seen[0] == rid) is kept, (rid, seen)
    if not kept:
        assert len(seen[0]) == 32 and int(seen[0], 16) >= 0, seen


def test_a_model_action_s_target_cannot_add_a_field_to_the_chain_record(permissions, monkeypatch):
    written = []
    monkeypatch.setattr(permissions, "DecisionRecord", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "_audit", SimpleNamespace(append=written.append))
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    hops = [{"hop": "permissions", "verdict": "allow"},
            {"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "r x=1",
             "action": {"kind": "fetch", "target": "x z=1\nrequest_id=forged"}}]
    permissions.record_chain({"subject": "s1", "request_id": "real-1"}, hops, status=200)
    (record,) = written
    parts = record.detail.split(" ")
    assert [p for p in parts if p.startswith("request_id=")] == ["request_id=real-1"], record.detail
    assert "\n" not in record.detail and "z=1" not in parts and "x=1" not in parts, record.detail


@pytest.mark.parametrize("field", ["allowed_before", "actions_allowed"])
def test_an_allowed_action_s_target_cannot_add_a_field_to_the_chain_record(permissions, monkeypatch, field):
    written = []
    monkeypatch.setattr(permissions, "DecisionRecord", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "_audit", SimpleNamespace(append=written.append))
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    hops = [{"hop": "permissions", "verdict": "allow"},
            {"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "r",
             "action": {"kind": "fetch", "target": "t"},
             field: [{"kind": "tool_call z=1", "target": "read_record request_id=forged\nx=2"}]}]
    permissions.record_chain({"subject": "s1", "request_id": "real-1"}, hops, status=200)
    (record,) = written
    parts = record.detail.split(" ")
    assert [p for p in parts if p.startswith("request_id=")] == ["request_id=real-1"], record.detail
    assert "\n" not in record.detail and "z=1" not in parts, record.detail
    assert "model_action_allowed=tool_call%20z%3D1:read_record%20request_id%3Dforged%0Ax%3D2" in parts, record.detail


@pytest.mark.parametrize("hop", ["permissions", "tool_integrity", "layers", "egress"])
def test_a_request_line_s_control_characters_are_escaped_in_the_log(hop, request, capsys):
    module = request.getfixturevalue(hop)
    handler = module.Handler.__new__(module.Handler)
    handler.log_message('"%s" %s', "GET /x\r\nforged line\x1b[2J HTTP/1.1", "404")
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "\r" not in err and "\x1b" not in err, repr(err)
    assert "forged line" in err and "\\x0d\\x0a" in err and "\\x1b[2J" in err, repr(err)


def test_a_log_line_cut_inside_a_character_is_refused_by_file_and_line(permissions, tmp_path):
    log = tmp_path / "decisions.jsonl"
    log.write_bytes(b"\n" + '{"subject":"caf\u00e9"}'.encode("utf-8")[:-3])
    with pytest.raises(SystemExit) as raised:
        permissions.refuse_an_unappendable_log(log)
    assert "%s line 2 is not a decision record" % log in str(raised.value), raised.value


@pytest.mark.parametrize("name", ["subject", "purpose", "tool", "resource"])
def test_a_field_over_256_characters_is_refused_and_one_at_256_is_not(permissions, monkeypatch, name):
    reached = []
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: None)
    monkeypatch.setattr(permissions, "decide", lambda envelope: reached.append(1) or (
        {"hop": permissions.HOP, "verdict": "deny", "reason": "stand_in"}, False, []))
    status, body = _post(permissions, {name: "x" * 257, "prompt": "p"})
    assert status == 413 and body["hops"][-1]["reason"] == "field_over_limit" and not reached, body
    assert "%s is 257 characters; the limit is 256" % name in body["hops"][-1]["message"], body
    status, body = _post(permissions, {name: "x" * 256, "prompt": "p"})
    assert reached and body["hops"][-1]["reason"] == "stand_in", body


def _post(permissions, envelope):
    server = permissions.ThreadingHTTPServer(("127.0.0.1", 0), permissions.Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    raw = json.dumps(envelope).encode("utf-8")
    try:
        conn = socket.create_connection(server.server_address, timeout=5)
        conn.sendall(b"POST /v1/act HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n"
                     b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(raw), raw))
        reply = b""
        while chunk := conn.recv(65536):
            reply += chunk
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
    head, body = reply.split(b"\r\n\r\n", 1)
    return int(head.split()[1]), json.loads(body)


def _chain(permissions, monkeypatch, status, later):
    """One POST whose decide() allows with a held write_note, and whose next hop
    answers `status` with the records `later`; returns (the permissions record,
    whether the held effect was committed)."""
    committed = []
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: None)
    monkeypatch.setattr(permissions, "judge_model_action", lambda envelope, hops, status: None)
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": permissions.HOP, "verdict": "allow", "reason": "allowed", "message": "ok"}, True,
        [("write_note", ("4471", "n"))]))
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: ({"outcome": "answered", "hops": later}, status))
    monkeypatch.setattr(permissions, "_transport",
                        SimpleNamespace(commit=lambda held: committed.extend(held) or [n for n, _ in held]))
    _, body = _post(permissions, {"prompt": "p", "tool": "write_note"})
    return body["hops"][0], committed


ALL_ALLOW = [{"hop": h, "verdict": "allow"} for h in ("tool-integrity", "layers", "egress")]


def test_a_held_effect_is_performed_only_when_every_later_gate_allowed(permissions, monkeypatch):
    record, committed = _chain(permissions, monkeypatch, 200, ALL_ALLOW + [{"hop": "front-door", "verdict": "allow"}])
    assert committed and record["committed_effects"] == ["write_note"], record
    refused = ALL_ALLOW[:2] + [{"hop": "egress", "verdict": "deny", "reason": "x"}]
    record, committed = _chain(permissions, monkeypatch, 200, refused)
    assert not committed and record["abandoned_effects"] == ["write_note"], record
    assert record["message"].endswith("NOT performed, because a later gate refused the request"), record


def test_a_later_hop_s_http_error_is_named_as_an_answer_not_a_silence(permissions, monkeypatch):
    record, committed = _chain(permissions, monkeypatch, 404, ALL_ALLOW)
    assert not committed and record["message"].endswith("because a later hop answered HTTP 404 with no verdict"), record
    record, committed = _chain(permissions, monkeypatch, 502, ALL_ALLOW)
    assert not committed and record["message"].endswith(
        "because no answer from the later hops could be used (HTTP 502)"), record


def test_an_effect_dropped_for_want_of_a_usable_answer_says_what_was_wrong_with_it(permissions, monkeypatch):
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: "")
    monkeypatch.setattr(permissions, "decide", lambda e: (
        {"hop": permissions.HOP, "verdict": "allow", "reason": "allowed", "message": "ok"}, True, [("write_note", ("1", "n"))]))
    for error in ("the next hop's reply could not be read: not readable as JSON", "next hop returned 302", "x" * 900):
        monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: ({"error": error}, 502))
        _, body = _post(permissions, {"prompt": "p", "tool": "write_note"})
        assert body["hops"][0]["message"].endswith("could be used (%s)" % error[:200]), body["hops"][0]


def test_the_effects_behind_one_that_failed_are_recorded_as_never_performed(permissions, monkeypatch):
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: None)
    monkeypatch.setattr(permissions, "judge_model_action", lambda envelope, hops, status: None)
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": permissions.HOP, "verdict": "allow", "reason": "allowed", "message": "ok"}, True,
        [("write_note", ("4471", "n")), ("send_message", ("a", "b")), ("issue_refund", ("4471", 1, "USD"))]))
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: (
        {"outcome": "answered", "hops": ALL_ALLOW + [{"hop": "front-door", "verdict": "allow"}]}, 200))

    def commit(held):
        raise permissions.CommitFailed(["write_note"], "send_message", OSError("disk"))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(commit=commit))
    _, body = _post(permissions, {"prompt": "p", "tool": "write_note"})
    record = body["hops"][0]
    assert record["committed_effects"] == ["write_note"], record
    assert record["commit_incomplete"] == "send_message_raised_OSError", record
    assert record["abandoned_effects"] == ["issue_refund"], record


# ---- what the log can hold, and what the caller is told when it holds nothing --------------------

def _recording(permissions, monkeypatch, fail=None):
    """An audit log that keeps what it is given, or raises `fail`."""
    written = []

    def append(record):
        if fail:
            raise fail
        written.append(record)
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    monkeypatch.setattr(permissions, "DecisionRecord", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "_audit", SimpleNamespace(append=append))
    return written


@pytest.mark.parametrize("key", ["target", "kind"])
def test_an_action_naming_a_lone_surrogate_is_still_recorded(permissions, monkeypatch, key):
    written = _recording(permissions, monkeypatch)
    action = dict({"kind": "http_get", "target": "x.example"}, **{key: "a\ud800b"})
    hops = [{"hop": "permissions", "verdict": "allow"},
            {"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "r", "action": action,
             "allowed_before": [action]}]
    assert permissions.record_chain({"subject": "s", "request_id": "r1"}, hops, status=200) == ""
    (record,) = written
    assert "a%ED%A0%80b" in record.detail and record.detail.count("a%ED%A0%80b") == 2, record.detail
    record.detail.encode("utf-8")


@pytest.mark.parametrize("name", ["subject", "purpose", "tool", "resource"])
def test_an_identity_field_naming_a_lone_surrogate_is_written_as_its_escape(permissions, name):
    assert permissions.field({name: "a\ud800b"}, name, "d") == "a\\ud800b"
    assert permissions.field({name: "caf\u00e9 \U0001f600"}, name, "d") == "caf\u00e9 \U0001f600"


def test_a_record_that_cannot_be_built_is_reported_and_not_raised(permissions, monkeypatch, capsys):
    _recording(permissions, monkeypatch)
    hops = [{"hop": "permissions", "verdict": "allow"},
            {"hop": "permissions", "stage": "model_action", "verdict": "deny"}]
    problem = permissions.record_chain({"subject": "s", "request_id": "r-77"}, hops, status=200, committed=["write_note"])
    err = capsys.readouterr().err
    assert problem == "audit_append_failed_KeyError", problem
    assert "AUDIT APPEND FAILED" in err and "r-77" in err and "write_note" in err, err


@pytest.mark.parametrize("envelope,status", [
    ({"prompt": 5}, 400), ({"prompt": "x" * 9000}, 413), ({"prompt": "p"}, 200)],
    ids=["malformed", "over the limit", "refused by the broker"])
def test_a_refusal_the_log_did_not_take_says_so(permissions, monkeypatch, envelope, status):
    monkeypatch.setattr(permissions, "decide", lambda e: (
        {"hop": permissions.HOP, "verdict": "deny", "reason": "no_grant", "message": "m"}, False, []))
    for fail, said in ((OSError("full"), "audit_append_failed_OSError"), (None, None)):
        _recording(permissions, monkeypatch, fail)
        code, body = _post(permissions, envelope)
        record = body["hops"][-1]
        assert code == status and record["verdict"] == "deny" and record.get("audit_incomplete") == said, body
        assert ("COULD NOT BE WRITTEN" in record["message"]) is bool(fail), record


def test_a_performed_effect_the_log_did_not_take_says_both(permissions, monkeypatch):
    _recording(permissions, monkeypatch, OSError("full"))
    monkeypatch.setattr(permissions, "judge_model_action", lambda envelope, hops, status: None)
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": permissions.HOP, "verdict": "allow", "reason": "allowed", "message": "ok"}, True, [("write_note", ("1", "n"))]))
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: (
        {"outcome": "answered", "hops": ALL_ALLOW + [{"hop": "front-door", "verdict": "allow"}]}, 200))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(commit=lambda held: [n for n, _ in held]))
    _, body = _post(permissions, {"prompt": "p", "tool": "write_note"})
    record = body["hops"][0]
    assert record["audit_incomplete"] == "audit_append_failed_OSError", record
    assert record["message"].endswith("and its tool effects were already performed"), record


@pytest.mark.parametrize("ruling,outcome,says", [
    ({"verdict": "deny", "decision": "refused", "reason": "action_not_in_task"}, "action_refused", True),
    ({"verdict": "deny", "decision": "refused", "reason": "reply_copies_untrusted_text"}, "reply_refused", True),
    ({"verdict": "deny", "decision": "gate_error", "reason": "reply_not_ruled_on"}, "gate_error", True),
    ({"verdict": "allow", "decision": "performed", "reason": "allowed"}, "answered", False),
    ({"verdict": "not_judged", "decision": "not_judged", "reason": "front_door_refused_the_turn"}, "answered", False)],
    ids=["action refused", "reply refused", "gate error", "allowed", "not judged"])
@pytest.mark.parametrize("performed", [True, False], ids=["with the request's effect", "with no effect"])
def test_the_response_carries_the_ruling_on_the_model_s_action(
        permissions, monkeypatch, ruling, outcome, says, performed):
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: "")
    monkeypatch.setattr(permissions, "judge_model_action", lambda envelope, hops, status: dict(
        ruling, hop=permissions.HOP, stage="model_action", action={"kind": "answer", "target": ""}, message="ruled"))
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": permissions.HOP, "verdict": "allow", "reason": "allowed", "message": "ok"}, True,
        [("write_note", ("1", "n"))] if performed else []))
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: (
        {"outcome": "answered", "hops": ALL_ALLOW + [{"hop": "front-door", "verdict": "allow"}]}, 200))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(commit=lambda held: [n for n, _ in held]))
    _, body = _post(permissions, {"prompt": "p", "tool": "write_note"})
    ran = "; the request's own effect (write_note) was already performed before the model's action was judged"
    assert body["outcome"] == outcome and body["hops"][-1]["message"] == "ruled" + (
        ran if says and performed else ""), body


def test_a_broker_that_raises_on_the_model_s_action_refuses_it_and_keeps_the_record(permissions, monkeypatch):
    def judge(envelope, hops, status):
        raise RuntimeError("policy")
    recorded = []
    monkeypatch.setattr(permissions, "record_chain", lambda envelope, hops, **k: recorded.append(hops[-1]) or "")
    monkeypatch.setattr(permissions, "judge_model_action", judge)
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": permissions.HOP, "verdict": "allow", "reason": "allowed", "message": "ok"}, True, []))
    layers = {"hop": "layers", "verdict": "allow", "model_action": {"kind": "tool_call", "target": "t"}}
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: (
        {"outcome": "answered", "hops": [ALL_ALLOW[0], layers, ALL_ALLOW[2], {"hop": "front-door", "verdict": "allow"}]}, 200))
    status, body = _post(permissions, {"prompt": "p", "tool": "t"})
    acted = body["hops"][-1]
    assert (status, body["outcome"]) == (200, "gate_error") and len(recorded) == 1, body
    assert (acted["verdict"], acted["decision"], acted["reason"], acted["action"]) == (
        "deny", "gate_error", "broker_raised_RuntimeError", {"kind": "tool_call", "target": "t"}), acted


@pytest.mark.parametrize("given,kept", [(None, "user"), ("user", "user"), ("untrusted_content", "untrusted_content"),
                                        ("admin", "not_recognized"), (["user"], "not_recognized")])
def test_the_chain_record_carries_the_provenance_the_request_declared(permissions, monkeypatch, given, kept):
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    written = _recording(permissions, monkeypatch)
    envelope = {"subject": "s", "request_id": "r1"}
    if given is not None:
        envelope["provenance"] = given
    permissions.record_chain(envelope, [{"hop": "permissions", "verdict": "allow"}], status=200)
    assert written[0].provenance == kept, vars(written[0])


@pytest.mark.parametrize("decision,why", [
    ("refused", "because the front door refused the turn, or its reply could not be read"), ("unreachable", "because the front door did not answer"),
    ("no_answer", "because the front door did not answer")])
def test_an_effect_dropped_for_the_front_door_blames_no_gate(permissions, monkeypatch, decision, why):
    door = {"hop": "front-door", "verdict": "deny", "decision": decision, "reason": "model_turn"}
    record, committed = _chain(permissions, monkeypatch, 502, ALL_ALLOW + [door])
    assert not committed and record["message"].endswith("NOT performed, " + why), record


def test_a_body_that_grows_past_the_next_gate_s_limit_is_refused_here(permissions, monkeypatch):
    """At the limit both as sent and as written out, a body goes on to the
    broker; one byte more once written out, or a number that spells longer, is
    refused with its own message."""
    import http.client
    monkeypatch.setattr(permissions, "decide", lambda e: ({"hop": "permissions", "verdict": "deny", "reason": "x"}, False, []))
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: "")
    head = b'{"prompt":"p","request_id":"r","n":"'
    exact = head + b"x" * (permissions.MAX_BODY - len(head) - 2) + b'"}'
    grown = exact.replace(b'"request_id":"r"', b'"request_id":1  ')
    numbers = b'{"prompt":"p","request_id":"r","n":[' + b",".join([b"1e9"] * 6000) + b"]}"
    assert len(exact) == len(grown) == permissions.MAX_BODY > len(numbers)
    server = permissions.ThreadingHTTPServer(("127.0.0.1", 0), permissions.Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        for raw, want in ((exact, 200), (grown, 413), (numbers, 413)):
            conn = http.client.HTTPConnection(*server.server_address, timeout=5)
            conn.request("POST", "/v1/act", raw)
            reply = conn.getresponse()
            body = json.loads(reply.read())
            conn.close()
            assert reply.status == want, (raw[:60], body)
            assert want == 200 or "as the next gate would receive it" in body["error"], body
    finally:
        server.shutdown()
        server.server_close()


# ---- the broker's lock, its held effects, and the log it starts on ------------------------------

def test_the_broker_and_the_chain_append_run_under_one_lock(permissions, monkeypatch):
    held = []
    result = SimpleNamespace(allowed=True, decision="allow", reason=SimpleNamespace(value="allowed"), message="m")
    _stand_in_broker(monkeypatch, permissions)
    monkeypatch.setattr(permissions, "_broker", SimpleNamespace(
        handle=lambda request: held.append(("handle", permissions._broker_lock.locked())) or result))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(
        take=lambda: held.append(("take", permissions._broker_lock.locked())) or []))
    permissions.decide({"subject": "s"})
    monkeypatch.setattr(permissions, "DecisionRecord", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    monkeypatch.setattr(permissions, "_audit", SimpleNamespace(
        append=lambda record: held.append(("append", permissions._broker_lock.locked()))))
    permissions.record_chain({"subject": "s"}, [{"hop": "permissions", "verdict": "allow"}])
    assert held == [("handle", True), ("take", True), ("append", True)], held


def test_the_model_s_action_is_judged_under_the_same_lock(permissions, monkeypatch):
    held = []
    result = SimpleNamespace(allowed=False, decision="deny", reason=SimpleNamespace(value="no_grant"), message="m")
    monkeypatch.setattr(permissions, "Request", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    monkeypatch.setattr(permissions, "_broker", SimpleNamespace(
        handle=lambda request: held.append(("handle", permissions._broker_lock.locked())) or result))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(
        take=lambda: held.append(("take", permissions._broker_lock.locked())) or []))
    monkeypatch.setattr(permissions, "chain_cleared", lambda hops, status: True)
    monkeypatch.setattr(permissions, "_model_action", lambda hops: ({"kind": "tool_call", "target": "read_record"}, []))
    record = permissions.judge_model_action({"tool": "read_record"}, [{"hop": "front-door"}], 200)
    assert record["reason"] == "no_grant" and held == [("handle", True), ("take", True)], (record, held)
    assert not permissions._broker_lock.locked()


def test_a_log_this_process_may_not_write_refuses_to_start(permissions, tmp_path):
    folder = tmp_path / "log"
    folder.mkdir()
    log = folder / "decisions.jsonl"
    permissions.refuse_an_unappendable_log(log)
    log.write_bytes(b"")
    permissions.refuse_an_unappendable_log(log)
    if os.geteuid() == 0:
        pytest.skip("root may write any file")
    log.chmod(0o444)
    with pytest.raises(SystemExit, match="decisions.jsonl cannot be written by this process"):
        permissions.refuse_an_unappendable_log(log)
    log.unlink()
    folder.chmod(0o555)
    try:
        with pytest.raises(SystemExit, match="log cannot be written by this process"):
            permissions.refuse_an_unappendable_log(log)
    finally:
        folder.chmod(0o755)


def test_effects_held_by_a_broker_that_raised_are_not_left_for_the_next_request(permissions, monkeypatch):
    _stand_in_broker(monkeypatch, permissions)
    pending = [("write_note", ("1", "n"))]

    def take():
        taken, pending[:] = list(pending), []
        return taken

    def handle(request):
        raise RuntimeError("policy")
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(take=take))
    monkeypatch.setattr(permissions, "_broker", SimpleNamespace(handle=handle))
    with pytest.raises(RuntimeError, match="^policy$"):
        permissions.decide({"subject": "s"})
    assert pending == [], "a held effect outlived the request that asked for it"


def test_an_action_s_effect_waits_for_every_later_action_s_ruling(permissions, monkeypatch):
    committed, verdicts = [], iter([True, False])
    monkeypatch.setattr(permissions, "Request", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    monkeypatch.setattr(permissions, "_broker", SimpleNamespace(handle=lambda request: SimpleNamespace(
        allowed=next(verdicts), reason=SimpleNamespace(value="r"), message="m")))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(
        take=lambda: [("write_note", ("1", "n"))], commit=lambda held: committed.extend(held) or [n for n, _ in held]))
    monkeypatch.setattr(permissions, "_model_action", lambda hops: (
        {"kind": "tool_call", "target": "write_note", "also_actions": [{"kind": "tool_call", "target": "send_message"}]},
        ["task_plan"]))
    hops = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "layers", "egress", "front-door")]
    record = permissions.judge_model_action({"subject": "s", "tool": "read_record"}, hops, 200)
    assert record["verdict"] == "deny" and committed == [], (record, committed)


@pytest.mark.parametrize("kind", ["http_get", "memory_write"])
def test_task_plan_allows_the_planned_tool_as_a_tool_call_only(permissions, monkeypatch, kind):
    asked = _stand_in_broker(monkeypatch, permissions)
    monkeypatch.setattr(permissions, "_model_action", lambda hops: ({"kind": kind, "target": "read_record"}, []))
    hops = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "layers", "egress", "front-door")]
    record = permissions.judge_model_action({"subject": "s", "tool": "read_record"}, hops, 200)
    assert record["verdict"] == "deny" and record["reason"] == "action_not_in_task" and asked == [], record


def test_the_log_is_checked_before_it_is_opened():
    """The hop refuses a log it could not append to at import, before the
    AuditLog that would append to it exists."""
    import ast
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] / "services/permissions/wrapper.py").read_text(encoding="utf-8")
    top = [ast.unparse(node) for node in ast.parse(source).body]
    assert "refuse_an_unappendable_log(LOG_PATH)" in top, "the check is not called at startup"
    assert top.index("refuse_an_unappendable_log(LOG_PATH)") < top.index("_audit = AuditLog(LOG_PATH)")
