"""What each hop says happened, and what the decision log keeps of it.

The hops are run over loopback: each test's next hop is a socket that answers,
drops, resets, redirects or sends something that is not HTTP, and each hop's
own handler is asked over HTTP, with its decision a stand-in. The tests of
the decision log also replace what writes it and what sends the request on.
"""
import contextlib
import json
import socket
import struct
import threading
from types import SimpleNamespace

import pytest

from test_containment import CHAIN
from test_gate_wrapper_details import _http
from test_hop_replies import SENDERS, hop  # noqa: F401  (the fixture)

FORWARDING = ("permissions", "tool_integrity", "layers")
GATES = tuple(h for h in CHAIN if h not in ("edge", "front-door"))
ALLOWED = [{"hop": h, "verdict": "allow"} for h in GATES]
DOOR = {"hop": "front-door", "verdict": "allow", "decision": "answered"}


@contextlib.contextmanager
def _next_hop(monkeypatch, module, answer):
    """A next hop that reads each request whole, then calls answer(conn).
    Yields the list of the requests it read."""
    listener = socket.create_server(("127.0.0.1", 0))
    read = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                got = b""
                while b"\r\n\r\n" not in got:
                    got += conn.recv(65536)
                head, body = got.split(b"\r\n\r\n", 1)
                length = next((int(line.split(b":")[1]) for line in head.lower().split(b"\r\n")
                               if line.startswith(b"content-length:")), 0)
                while len(body) < length:
                    body += conn.recv(65536)
                read.append((head.split(b"\r\n")[0].decode(), body))
                answer(conn)
    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(module, "NEXT_HOP", "http://127.0.0.1:%d/v1/act" % listener.getsockname()[1])
    try:
        yield read
    finally:
        listener.close()


def _reset(conn):
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def _json(status, body, extra=""):
    raw = json.dumps(body).encode()
    return lambda conn: conn.sendall(("HTTP/1.1 %d X\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n"
                                      % (status, extra, len(raw))).encode() + raw)


# ---- a next hop that read the request is not called unreachable ----------------------------------

@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
@pytest.mark.parametrize("answer,says,known", [
    (lambda conn: None, "did not answer: RemoteDisconnected", None),
    (_reset, "did not answer: ConnectionResetError", None),
    (lambda conn: conn.sendall(b"not http at all\r\n\r\n"), "reply could not be read: BadStatusLine", True),
], ids=["closed", "reset", "not http"])
def test_a_next_hop_that_read_the_request_is_not_called_unreachable(hop, sender, monkeypatch, answer, says, known):  # noqa: F811
    with _next_hop(monkeypatch, hop, answer) as read:
        body, status = getattr(hop, sender)({"prompt": "hello"})
    assert len(read) == 1 and status == 502 and body["error"].endswith(says), (read, body)
    if sender == "ask_model":
        assert hop._delivery(body, status, True) == (known, "refused" if known else "no_answer"), body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_next_hop_that_takes_no_connection_is_unreachable(hop, sender, monkeypatch):  # noqa: F811
    with socket.socket() as taken:      # bound and not listening, so no other process answers there
        taken.bind(("127.0.0.1", 0))
        monkeypatch.setattr(hop, "NEXT_HOP", "http://127.0.0.1:%d/v1/act" % taken.getsockname()[1])
        body, status = getattr(hop, sender)({"prompt": "hello"})
    assert status == 502 and body["error"].endswith("unreachable: URLError"), body
    if sender == "ask_model":
        assert hop._delivery(body, status, True) == (False, "unreachable"), body


@pytest.mark.parametrize("broke", [ConnectionResetError, BrokenPipeError, ConnectionAbortedError])
def test_a_connection_that_broke_while_being_written_leaves_delivery_unknown(egress, monkeypatch, broke):
    def urlopen(req, timeout=None):
        raise egress.urllib.error.URLError(broke("x"))
    monkeypatch.setattr(egress, "NEXT_HOP", "http://next-hop:3000/v1/act")
    monkeypatch.setattr(egress.urllib.request, "urlopen", urlopen)
    body, status = egress.ask_model({"message": "m"})
    assert egress._delivery(body, status, True) == (None, "no_answer") and "did not answer" in body["error"], body


@contextlib.contextmanager
def _own_opener(module):
    """The opener this hop installs. urllib holds one for the process, where
    the hops are imported side by side, so the statement that builds the
    hop's own is run again, and the one before it put back."""
    import ast
    with open(module.__file__, "rb") as f:
        (build,) = [n for n in ast.parse(f.read()).body
                    if isinstance(n, ast.Expr) and ast.unparse(n).startswith("urllib.request.install_opener(")]
    before = module.urllib.request._opener
    try:
        exec(compile(ast.Module([build], []), "opener", "exec"), vars(module))
        yield
    finally:
        module.urllib.request.install_opener(before)


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("place", ["another hop", "http://["], ids=["readable", "not a URL"])
def test_a_redirect_is_an_error_and_is_not_followed(hop, sender, monkeypatch, status, place):  # noqa: F811
    with _own_opener(hop), _next_hop(monkeypatch, hop, lambda conn: _json(200, {"hops": [], "answer": "elsewhere"})(conn)) as elsewhere:
        target = hop.NEXT_HOP if place == "another hop" else place
        with _next_hop(monkeypatch, hop, _json(status, {}, "Location: %s\r\n" % target)) as read:
            body, got = getattr(hop, sender)({"prompt": "hello"})
    assert got == 502 and "answer" not in body and len(read) == 1 and elsewhere == [], (got, body, elsewhere)
    assert "unreachable" not in str(body), body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_proxy_the_environment_names_is_not_used(hop, sender, monkeypatch):  # noqa: F811
    """An opener reads the environment when it is built, which each hop does
    once at import, so the statement that builds it is run again here."""
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    with _own_opener(hop), _next_hop(monkeypatch, hop, _json(200, {"outcome": "answered", "hops": []})) as read:
        _, status = getattr(hop, sender)({"prompt": "hello"})
    assert status == 200 and read[0][0] == "POST /v1/act HTTP/1.1", read


# ---- the length header, and a burst of callers ---------------------------------------------------

@pytest.mark.parametrize("gate", FORWARDING + ("egress",))
@pytest.mark.parametrize("given,status", [("9" * 5000, 413), ("0" * 5000 + "2", 400), ("65537", 413),
                                          ("0" * 20 + "65537", 413), ("1" + "0" * 9, 413), ("0", 400)])
def test_a_length_of_any_number_of_digits_is_answered(gate, given, status, request):
    module = request.getfixturevalue(gate)
    server = module.Server(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        with socket.create_connection(server.server_address, timeout=5) as conn:
            conn.sendall(b"POST /v1/act HTTP/1.1\r\nHost: t\r\nContent-Length: " + given.encode() + b"\r\n\r\n[]")
            assert conn.recv(4096).split()[1] == str(status).encode()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("gate", FORWARDING + ("egress",))
def test_each_hop_serves_with_a_queue_that_holds_a_burst(gate, request, monkeypatch):
    module = request.getfixturevalue(gate)
    served = []
    monkeypatch.setattr(module.Server, "server_bind", lambda self: None)
    monkeypatch.setattr(module.Server, "server_activate", lambda self: None)
    monkeypatch.setattr(module.Server, "serve_forever", lambda self: served.append(self))
    module.main()
    (server,) = served
    server.socket.close()
    assert server.request_queue_size >= 128 and server.RequestHandlerClass is module.Handler


# ---- a record from the next hop is one it can have written ---------------------------------------

@pytest.mark.parametrize("gate,later", [("permissions", GATES[1:] + ("front-door",)),
                                        ("tool_integrity", GATES[2:] + ("front-door",)),
                                        ("layers", GATES[3:] + ("front-door",))])
def test_a_reply_carries_records_of_later_hops_only(gate, later, request):
    module = request.getfixturevalue(gate)
    for name in GATES + ("front-door", "x committed=issue_refund", ""):
        for verdict in ("allow", "deny", "not_judged", "allow request_id=f", ""):
            taken = module._is_record({"hop": name, "verdict": verdict})
            assert taken is (name in later and verdict in ("allow", "deny")), (name, verdict)
    good = {"hop": later[0], "verdict": "allow"}
    for bad in ({"stage": "model_action"}, {"left_out": 5}, {"left_out": [{}]}, {"left_out": "task_plan"}, {"left_out": None}):
        assert not module._is_record(dict(good, **bad)), bad
    assert module._is_record(dict(good, left_out=["task_plan"]))


# ---- each hop's reply ----------------------------------------------------------------------------

@pytest.mark.parametrize("gate", FORWARDING)
@pytest.mark.parametrize("status,sent", [(200, 200), (400, 400), (413, 413), (499, 499), (500, 502), (503, 502)])
def test_a_later_hop_s_status_and_records_reach_the_caller_in_the_order_they_ran(gate, status, sent, request, monkeypatch):
    module = request.getfixturevalue(gate)
    later = [dict(h) for h in ALLOWED + [DOOR]][list(FORWARDING).index(gate) + 1:]
    own = {"hop": module.HOP, "verdict": "allow", "reason": "ok"}
    monkeypatch.setattr(module, "decide", lambda envelope: (own, True, []) if gate == "permissions" else
                        (own, True, envelope) if gate == "layers" else (own, True))
    if gate == "permissions":
        monkeypatch.setattr(module, "record_chain", lambda *a, **k: "")
    with _next_hop(monkeypatch, module, _json(status, {"outcome": "answered", "hops": later, "request_id": "theirs"})):
        got, _, raw = _http(module, "POST", "/v1/act", b'{"prompt": "p", "request_id": "mine"}')
    body = json.loads(raw)
    assert got == sent and [h["hop"] for h in body["hops"]] == [module.HOP] + [h["hop"] for h in later], (got, body)
    if gate == "permissions":
        assert body["request_id"] == "mine" and body["outcome"] == ("answered" if status < 400 else "failed"), body


def test_an_answer_with_a_gate_s_record_missing_is_not_called_answered(permissions, monkeypatch):
    monkeypatch.setattr(permissions, "decide", lambda envelope: ({"hop": "permissions", "verdict": "allow"}, True, []))
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: "")
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: ({"outcome": "answered", "hops": []}, 200))
    assert json.loads(_http(permissions, "POST", "/v1/act", b'{"prompt": "p"}')[2])["outcome"] == "failed"


def _asked(egress, monkeypatch, answer):
    record = {"hop": "egress", "verdict": "allow", "reason": "no_identifier_found"}
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline: (dict(record), True))
    with _next_hop(monkeypatch, egress, answer) as read:
        status, _, raw = _http(egress, "POST", "/v1/act", b'{"prompt": "p", "framing": ["note"]}')
    assert len(read) == 1, read
    return status, json.loads(raw)


@pytest.mark.parametrize("decision", ["refused", "deny", "unscreenable", "malformed_offer", "invalid_request",
                                      "gate_error", "changed", None])
@pytest.mark.parametrize("hop,sender", [("permissions", "forward"), ("tool_integrity", "forward"),
                                        ("layers", "forward"), ("egress", "ask_model")])
def test_a_refused_request_is_sent_no_further_whatever_the_refusal_is_called(
        request, monkeypatch, hop, sender, decision):
    module, sent = request.getfixturevalue(hop), []
    record = {"hop": module.HOP, "verdict": "deny", "decision": decision, "reason": "r"}
    rest = {"permissions": ([],), "layers": ({"prompt": "p"},)}.get(hop, ())
    monkeypatch.setattr(module, "decide", lambda *a: (dict(record), False) + rest)
    monkeypatch.setattr(module, sender, lambda *a, **k: sent.append(a) or ({"outcome": "answered"}, 200))
    if hop == "permissions":
        monkeypatch.setattr(module, "record_chain", lambda *a, **k: "")
    status, _, raw = _http(module, "POST", "/v1/act", b'{"prompt": "p"}')
    body = json.loads(raw)
    assert (status, body["outcome"], sent) == (200, "denied", []) and body["hops"][-1]["reason"] == "r", body


def _turn(body):
    door = body["hops"][-1]
    assert (door["hop"], door["reason"]) == ("front-door", "model_turn"), body
    return {k: door[k] for k in ("verdict", "decision", "message", "front_door_code", "tools_called", "iterations")}


def test_egress_reports_an_answer_whole(egress, monkeypatch):
    status, body = _asked(egress, monkeypatch, _json(200, {
        "answer": "four", "provider": "offline", "iterations": 2, "toolCalls": [{"name": "calculator"}, "x"]}))
    assert (status, body["outcome"], body["answer"], body["provider"]) == (200, "answered", "four", "offline"), body
    assert _turn(body) == {"verdict": "allow", "decision": "answered", "message": "the front door answered",
                           "front_door_code": None, "tools_called": ["calculator"], "iterations": 2}, body
    assert body["hops"][0]["framing_delivered"] is True, body


@pytest.mark.parametrize("calls, called", [([], []), (["x"], None), ([{"name": 3}], None), ("x", None),
                                           ([{"name": "a"}, {"name": None}], ["a"])])
def test_a_list_that_names_no_tool_is_not_reported_as_no_call(egress, monkeypatch, calls, called):
    _, body = _asked(egress, monkeypatch, _json(200, {"answer": "a", "toolCalls": calls}))
    assert _turn(body)["tools_called"] == called, body


@pytest.mark.parametrize("error", [{"a": 1}, "", None, 3])
def test_an_error_that_is_not_text_is_not_the_record_s_message(egress, monkeypatch, error):
    _, body = _asked(egress, monkeypatch, _json(200, {"answer": "a", "error": error}))
    assert _turn(body)["message"] == "the front door answered", body


def test_egress_reports_a_typed_refusal_whole(egress, monkeypatch):
    raw = json.dumps({"code": "max_iterations_exceeded", "detail": "8 turns"}).encode()
    status, body = _asked(egress, monkeypatch, lambda conn: conn.sendall(
        b"HTTP/1.1 500 X\r\nContent-Type: application/problem+json\r\nContent-Length: %d\r\n\r\n%s" % (len(raw), raw)))
    assert (status, body["outcome"]) == (502, "failed"), body
    assert _turn(body) == {"verdict": "deny", "decision": "refused", "message": "max_iterations_exceeded: 8 turns",
                           "front_door_code": "max_iterations_exceeded", "tools_called": None, "iterations": None}, body
    assert body["hops"][0]["framing_delivered"] is True, body


@pytest.mark.parametrize("content_type", ["application/json", "text/html", ""])
def test_egress_takes_no_code_from_an_error_that_is_not_problem_json(egress, monkeypatch, content_type):
    raw = json.dumps({"code": "max_iterations_exceeded", "detail": "8 turns"}).encode()
    _, body = _asked(egress, monkeypatch, lambda conn: conn.sendall(
        b"HTTP/1.1 500 X\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s" % (content_type.encode(), len(raw), raw)))
    turn = _turn(body)
    assert turn["front_door_code"] is None and turn["message"] == "front door returned 500", body


def test_layers_lists_the_defenses_it_does_not_run(layers, monkeypatch):
    for name, value in (("FULL_STACK", frozenset({"d_layer", "c_layer"})), ("DEFENSE_ORDER", ["d_layer", "b_gate", "c_layer"]),
                        ("ALL_DEFENSES", {"c_layer", "d_layer", "b_gate", "a_gate"}), ("WEAKENABLE", {"m", "c_layer"}),
                        ("MARKING", {"m"}), ("LAB_DEFENSES", {"plan"}), ("REPLY_DEFENSES", {"guard"})):
        monkeypatch.setattr(layers, name, value)
    _, _, raw = _http(layers, "GET", "/v1/defenses", b"")
    listed = json.loads(raw)
    assert "cannot be weakened from the wire" in listed.pop("note")
    assert listed == {"full_stack": ["c_layer", "d_layer"], "weakenable": ["c_layer", "m"], "framing_without_verdict": ["m"],
                      "order": ["d_layer", "c_layer"], "not_applied_by_this_hop": ["a_gate", "b_gate"],
                      "applied_by_permissions": ["plan"], "ruled_here_refused_by_permissions": ["guard"]}, listed


def test_egress_reports_a_dropped_connection_as_delivery_not_known(egress, monkeypatch):
    status, body = _asked(egress, monkeypatch, lambda conn: None)
    assert (status, body["outcome"], _turn(body)["decision"]) == (502, "failed", "no_answer"), body
    assert _turn(body)["message"] == "front door did not answer: RemoteDisconnected", body
    assert body["hops"][0]["framing_delivered"] is None, body


@pytest.mark.parametrize("status", [200, 400])
def test_the_front_door_cannot_write_egress_s_own_facts(egress, monkeypatch, status):
    _, body = _asked(egress, monkeypatch, _json(status, {
        "answer": "a", "sent": False, "front_door_unknown": True, "front_door_answered": False, "front_door_code": "x"}))
    turn = _turn(body)
    assert turn["decision"] == ("answered" if status == 200 else "refused") and turn["front_door_code"] is None, body
    assert body["hops"][0]["verdict"] == "allow" and body["hops"][0]["framing_delivered"] is True, body


def test_an_effect_dropped_with_nothing_sent_says_so(permissions, monkeypatch):
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": "permissions", "verdict": "allow", "message": "ok"}, True, [("write_note", ("1", "n"))]))
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: "")
    monkeypatch.setattr(permissions, "TIMEOUT", 0)
    monkeypatch.setattr(permissions, "NEXT_HOP", "http://next-hop:3000/v1/act")
    body = json.loads(_http(permissions, "POST", "/v1/act", b'{"prompt": "p"}')[2])
    assert body["hops"][0]["message"].endswith(
        "NOT performed, because it was not sent to the next hop: no time was left to send within 0 s"), body


def test_a_later_hop_s_word_that_it_sent_nothing_is_not_this_hop_s(permissions, monkeypatch):
    """The next hop read the request; one after it had no time to send."""
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": "permissions", "verdict": "allow", "message": "ok"}, True, [("write_note", ("1", "n"))]))
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: "")
    monkeypatch.setattr(permissions, "forward", lambda *a, **k: (
        {"error": "no time was left to send within 40 s", "sent": False,
         "hops": [{"hop": "tool-integrity", "verdict": "allow"}]}, 502))
    message = json.loads(_http(permissions, "POST", "/v1/act", b'{"prompt": "p"}')[2])["hops"][0]["message"]
    assert "NOT performed, because no answer from the later hops could be used (no time was left" in message, message


# ---- the decision log ----------------------------------------------------------------------------

class _Provenance:
    USER = SimpleNamespace(value="user")


def _logged(permissions, monkeypatch, later, status=200, effects=("write_note", "send_message"), fail=None, acted=None):
    """The detail of the record one POST appends to the decision log."""
    written = []

    def commit(held):
        if fail is not None:
            names = [name for name, _ in held]
            raise permissions.CommitFailed(names[:fail], names[fail], OSError("disk"))
        return [name for name, _ in held]
    monkeypatch.setattr(permissions, "Provenance", _Provenance)
    monkeypatch.setattr(permissions, "DecisionRecord", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "_audit", SimpleNamespace(append=written.append))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(commit=commit))
    monkeypatch.setattr(permissions, "judge_model_action", lambda envelope, hops, status: acted)
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": "permissions", "verdict": "allow"}, True, [(name, ()) for name in effects]))
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: ({"outcome": "answered", "hops": later}, status))
    _http(permissions, "POST", "/v1/act", b'{"prompt": "p", "request_id": "r1"}')
    (record,) = written
    return record


LATER = ALLOWED[1:] + [DOOR]
CLEARED = "permissions=allow tool-integrity=allow layers=allow egress=allow front-door=allow"


def test_the_log_names_what_was_performed(permissions, monkeypatch):
    record = _logged(permissions, monkeypatch, LATER)
    assert (record.decision, record.detail) == (
        "allow", CLEARED + " committed=write_note,send_message request_id=r1"), record


def test_the_log_names_what_was_abandoned(permissions, monkeypatch):
    refused = ALLOWED[1:3] + [{"hop": "egress", "verdict": "deny", "reason": "x"}]
    record = _logged(permissions, monkeypatch, refused)
    assert (record.decision, record.detail) == (
        "deny", "permissions=allow tool-integrity=allow layers=allow egress=deny "
                "abandoned=write_note,send_message request_id=r1"), record


def test_the_log_names_the_effect_that_failed_and_what_ran_before_and_behind_it(permissions, monkeypatch):
    record = _logged(permissions, monkeypatch, LATER, effects=("write_note", "send_message", "issue_refund"), fail=1)
    assert record.detail == (CLEARED + " committed=write_note commit_incomplete=send_message_raised_OSError "
                             "abandoned=issue_refund request_id=r1"), record


def test_the_log_names_the_model_s_action_and_its_effects_apart_from_the_gates(permissions, monkeypatch):
    acted = {"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "why",
             "action": {"kind": "tool_call", "target": "write_note"},
             "committed_effects": ["write_note"], "commit_incomplete": "send_message_raised_OSError",
             "abandoned_effects": ["issue_refund", "x"]}
    record = _logged(permissions, monkeypatch, LATER, effects=(), acted=acted)
    assert (record.decision, record.detail) == (
        "allow", CLEARED + " model_action=deny model_action=tool_call:write_note:why model_action_committed=write_note "
                           "model_action_commit_incomplete=send_message_raised_OSError "
                           "model_action_abandoned=issue_refund,x request_id=r1"), record


def test_a_log_line_that_is_json_and_not_a_record_refuses_to_start(permissions, monkeypatch, tmp_path):
    """The component's own reader decides what a record is, and the hash the
    next append links to must be on the line by name."""
    def validate(line):
        if "session_id" not in json.loads(line):
            raise ValueError("field required")
    monkeypatch.setattr(permissions, "DecisionRecord", SimpleNamespace(model_validate_json=validate))
    log = tmp_path / "decisions.jsonl"
    log.write_text('{"session_id": "s", "record_hash": "a"}\n')
    permissions.refuse_an_unappendable_log(log)
    for line, why in (('{"note": "x", "record_hash": "a"}', "field required"), ('{"session_id": "s"}', "no record_hash")):
        log.write_text(line + "\n")
        with pytest.raises(SystemExit, match="line 1 is not a decision record .*%s" % why):
            permissions.refuse_an_unappendable_log(log)


@pytest.mark.parametrize("tail,starts", [(b" ", True), (b"\t\r", True), ("\u00a0".encode(), False), ("\u0085".encode(), False),
                                         (b"\x1c", False)])
def test_a_record_is_stripped_as_the_component_strips_it(permissions, monkeypatch, tmp_path, tail, starts):
    """The component strips a line's bytes, so a character only str.strip() takes off makes every append fail."""
    monkeypatch.setattr(permissions, "DecisionRecord", SimpleNamespace(model_validate_json=json.loads))
    log = tmp_path / "decisions.jsonl"
    log.write_bytes(b'{"record_hash": "a"}' + tail + b"\n")
    if starts:
        permissions.refuse_an_unappendable_log(log)
    else:
        with pytest.raises(SystemExit, match="line 1 is not a decision record"):
            permissions.refuse_an_unappendable_log(log)


def test_a_log_whose_last_record_lost_its_newline_refuses_to_start(permissions, monkeypatch, tmp_path):
    monkeypatch.setattr(permissions, "DecisionRecord", SimpleNamespace(model_validate_json=json.loads))
    log = tmp_path / "decisions.jsonl"
    record = b'{"record_hash": "a"}'
    for whole in (b"", record + b"\n", record + b"\n" + record + b"\n"):
        log.write_bytes(whole)
        permissions.refuse_an_unappendable_log(log)
    log.write_bytes(record + b"\n" + record)
    with pytest.raises(SystemExit, match="line 2 is a record cut before its newline"):
        permissions.refuse_an_unappendable_log(log)
    log.write_text('{"record_hash": "a"}\n  ', encoding="utf-8")
    with pytest.raises(SystemExit, match="line 2 is blanks with no newline"):
        permissions.refuse_an_unappendable_log(log)


def test_layers_sends_on_the_text_the_defenses_produced(layers, monkeypatch):
    sent = []
    monkeypatch.setattr(layers, "decide", lambda envelope: (
        {"hop": "layers", "verdict": "allow"}, True, dict(envelope, prompt="defended", framing=["note"])))
    monkeypatch.setattr(layers, "forward", lambda envelope, arrived=None: sent.append(envelope) or ({"outcome": "answered"}, 200))
    _http(layers, "POST", "/v1/act", b'{"prompt": "as it came", "tool": "t"}')
    assert sent == [{"prompt": "defended", "tool": "t", "framing": ["note"]}], sent


@pytest.mark.parametrize("framing,delivered", [([], False), (["note"], True)])
def test_framing_that_was_never_built_is_not_said_to_be_delivered(egress, monkeypatch, framing, delivered):
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline: ({"hop": "egress", "verdict": "allow"}, True))
    with _next_hop(monkeypatch, egress, _json(200, {"answer": "a"})):
        _, _, raw = _http(egress, "POST", "/v1/act", json.dumps({"prompt": "p", "framing": framing}).encode())
    assert json.loads(raw)["hops"][0]["framing_delivered"] is delivered, raw


def test_a_message_egress_cannot_send_is_a_refusal_by_name(egress, monkeypatch):
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline: ({"hop": "egress", "verdict": "allow"}, True))
    monkeypatch.setattr(egress, "ask_model", lambda *a, **k: pytest.fail("sent"))
    status, _, raw = _http(egress, "POST", "/v1/act", b'{"prompt": "  "}')
    body = json.loads(raw)
    (hop,) = body["hops"]
    assert (status, body["outcome"], hop["verdict"], hop["decision"], hop["reason"]) == (
        200, "denied", "deny", "cannot_send", "nothing_left_to_send"), body


def test_egress_sends_the_message_and_the_framing_and_nothing_else(egress, monkeypatch):
    sent = []
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline: ({"hop": "egress", "verdict": "allow"}, True))
    monkeypatch.setattr(egress, "ask_model", lambda payload, arrived: sent.append(payload) or ({"outcome": "answered"}, 200))
    for framing in (["one note"], "one note"):
        _http(egress, "POST", "/v1/act", json.dumps({
            "prompt": "p", "framing": framing, "subject": "s", "arguments": {"to": "x"}, "hops": []}).encode())
    assert sent == [{"message": "p", "system": "one note"}] * 2, sent
