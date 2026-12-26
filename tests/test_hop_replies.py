"""Each hop refuses a next-hop reply whose `hops` is not a list of records, and
gives up on a caller's connection after a bounded time."""
import contextlib
import http.client
import json
import socket
import threading
import time
import types

import pytest

from test_gate_wrapper_details import _http

FORWARDING = ["permissions", "tool_integrity", "layers"]
ALL = FORWARDING + ["egress"]


@pytest.fixture
def hop(request):
    return request.getfixturevalue(request.param)


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
@pytest.mark.parametrize("hops", ["ok", None, 7, {"hop": "x"}, ["x"], [{"hop": "x"}, 3]])
def test_a_reply_whose_hops_are_not_records_is_refused(hop, hops):
    body, status = hop._with_records({"hops": hops}, 200)
    assert status == 502 and "hops" not in body


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
@pytest.mark.parametrize("record", [
    {"verdict": "allow"}, {"hop": "egress"}, {"hop": "egress", "verdict": None},
    {"hop": 3, "verdict": "allow"},
    {"hop": "permissions", "verdict": "deny"},
    {"hop": "egress", "verdict": "deny", "stage": "model_action", "action": {"kind": "x", "target": "y"}}])
def test_a_record_that_names_no_later_hop_or_verdict_or_is_a_model_action_is_refused(hop, record):
    body, status = hop._with_records({"hops": [{"hop": "egress", "verdict": "allow"}, record]}, 200)
    assert status == 502 and "hops" not in body


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
@pytest.mark.parametrize("body", [[], "ok", None, 3])
def test_a_reply_that_is_not_an_object_is_refused(hop, body):
    reply, status = hop._with_records(body, 200)
    assert status == 502 and "not a JSON object" in reply["error"]


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
def test_a_reply_of_records_is_passed_on(hop):
    for says in ({"outcome": "answered"}, {"error": "e"}):
        reply = dict(says, hops=[{"hop": "egress", "verdict": "allow"}])
        for status in (200, 403):
            assert hop._with_records(reply, status) == (reply, status)


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
def test_a_reply_that_states_no_outcome_and_no_error_is_said_to(hop):
    records = [{"hop": "egress", "verdict": "allow"}]
    for given, status in ((200, 502), (399, 502), (400, 400), (403, 403)):
        assert hop._with_records({"hops": records}, given) == (
            {"hops": records, "error": "the next hop answered %d with no outcome and no error" % given}, status)
    for empty in ({"outcome": None}, {"outcome": " "}, {"outcome": 5}, {"error": ""}, {"error": None, "outcome": []}):
        body, status = hop._with_records(dict(empty, hops=records), 200)
        assert status == 502 and body["error"].endswith("no outcome and no error"), (empty, body)
    for error in ({"code": "rate_limited"}, ["a" * 300]):
        body, status = hop._with_records({"error": error}, 429)
        assert status == 429 and body["error"].endswith(" that can be read, but " + json.dumps(error)[:200]), body


@contextlib.contextmanager
def _serving(hop):
    """The hop's own Handler on a ThreadingHTTPServer at a free loopback port."""
    server = hop.ThreadingHTTPServer(("127.0.0.1", 0), hop.Handler)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield server.server_address
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("hop", ALL, indirect=True)
def test_the_handler_times_out_a_silent_caller(hop, monkeypatch):
    """A caller that sends one byte of a 100-byte body loses its connection
    once Handler.timeout passes."""
    assert isinstance(hop.Handler.timeout, (int, float)) and 0 < hop.Handler.timeout <= 60
    monkeypatch.setattr(hop.Handler, "timeout", 0.5)
    with _serving(hop) as address:
        conn = socket.create_connection(address, timeout=3)
        try:
            conn.sendall(b"POST /v1/act HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\nx")
            started = time.monotonic()
            try:
                while conn.recv(4096):
                    pass
            except TimeoutError:
                pytest.fail("the hop still held a silent caller's connection after 3 s")
            assert time.monotonic() - started < 2.5
        finally:
            conn.close()


class _Reply:
    status = 200

    def __init__(self, body):
        self._body = body

    def read(self, size=-1):
        out = self._body if size < 0 else self._body[:size]
        self._body = self._body[len(out):]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        """Let an exception raised inside the block propagate."""
        return False


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
def test_forward_refuses_a_reply_whose_hops_are_not_records(hop, monkeypatch):
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")
    monkeypatch.setattr(hop.urllib.request, "urlopen",
                        lambda req, timeout=None: _Reply(b'{"hops": "ok"}'))
    body, status = hop.forward({"prompt": "hello"})
    assert status == 502 and "hops" not in body


def test_permissions_waits_for_the_gates_compose_puts_after_it(permissions):
    """LATER_GATES names, in order, the services compose.yml chains after
    permissions through NEXT_HOP_URL, up to the model."""
    import re
    from pathlib import Path
    compose = (Path(__file__).resolve().parents[1] / "compose.yml").read_text(encoding="utf-8")
    nxt, service = {}, None
    for line in compose.splitlines():
        m = re.match(r"^  ([a-z-]+):$", line)
        if m:
            service = m.group(1)
        m = re.search(r'NEXT_HOP_URL: "http://([a-z-]+):', line)
        if m:
            nxt[service] = m.group(1)
    chain, at = [], nxt.get("permissions")
    while at in nxt:
        assert at not in chain, "compose.yml chains %s back to itself: %s" % (at, chain)
        chain.append(at)
        at = nxt[at]
    assert chain, "compose.yml names no hop after permissions; THE ORDER WAS NOT CHECKED"
    assert tuple(chain) == permissions.LATER_GATES, (chain, permissions.LATER_GATES)


def test_the_chain_is_cleared_only_with_an_allow_from_every_later_gate(permissions):
    allow = [{"hop": g, "verdict": "allow"} for g in ("permissions",) + permissions.LATER_GATES + ("front-door",)]
    assert permissions.chain_cleared(allow, 200)
    for status in (400, 413, 429, 499, 502):
        assert not permissions.chain_cleared(allow, status), status
    assert permissions.chain_cleared(allow, 399)
    for i in range(1, len(allow)):
        assert not permissions.chain_cleared(allow[:i] + allow[i + 1:], 200), allow[i]
        refused = [dict(h) for h in allow]
        refused[i]["verdict"] = "deny"
        assert not permissions.chain_cleared(refused, 200), refused[i]


@pytest.mark.parametrize("said", [{"outcome": "denied"}, {"outcome": "failed"}, {"error": "broke"},
                                  {"outcome": "answered", "error": "broke"}])
def test_a_reply_that_contradicts_its_allowing_records_performs_nothing(permissions, monkeypatch, said):
    later = [{"hop": g, "verdict": "allow"} for g in permissions.LATER_GATES + ("front-door",)]
    done = []
    monkeypatch.setattr(permissions, "record_chain", lambda *a, **k: None)
    monkeypatch.setattr(permissions, "decide", lambda envelope: (
        {"hop": permissions.HOP, "verdict": "allow", "message": "ok"}, True, [("write_note", ("4471", "n"))]))
    monkeypatch.setattr(permissions, "forward", lambda envelope, arrived=None: (dict(said, hops=later), 200))
    monkeypatch.setattr(permissions, "_transport", types.SimpleNamespace(commit=lambda held: done.append(held) or []))
    status, _, body = _http(permissions, "POST", "/v1/act", b'{"prompt": "p"}')
    body = json.loads(body)
    assert (status, body["outcome"], done) == (502, "failed", []), body
    assert body["hops"][0]["abandoned_effects"] == ["write_note"], body


@pytest.mark.parametrize("hop", ALL, indirect=True)
def test_a_real_reply_that_drips_is_left_at_its_deadline(hop):
    """A response read whole blocks until its last byte, so only one read as
    the bytes come is left on time."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            peer, _ = listener.accept()
            with peer, contextlib.suppress(OSError):
                peer.recv(65536)
                peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                for _ in range(40):
                    time.sleep(0.05)
                    peer.sendall(b" ")
        threading.Thread(target=serve, daemon=True).start()
        client = http.client.HTTPConnection(*listener.getsockname(), timeout=5)
        with contextlib.closing(client):
            client.request("GET", "/")
            response = client.getresponse()
            started = time.monotonic()
            with pytest.raises(hop.UnreadableReply, match="not finished within"):
                hop._read_reply(response, started + 0.3)
            assert time.monotonic() - started < 1.5


def _opener(hop, monkeypatch, raw, status=200):
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")
    reply = _Reply(raw)
    reply.status = status
    asked = []
    real_read = reply.read

    def read(size=-1):
        asked.append(size)
        return real_read(size)
    reply.read = read
    monkeypatch.setattr(hop.urllib.request, "urlopen", lambda req, timeout=None: reply)
    return asked


def _send(hop, name):
    return getattr(hop, name)({"prompt": "hello"})


SENDERS = [("permissions", "forward"), ("tool_integrity", "forward"),
           ("layers", "forward"), ("egress", "ask_model")]


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_over_the_size_limit_is_refused_and_read_no_further(hop, sender, monkeypatch):
    raw = b'{"outcome": "answered", "hops": [], "pad": "' + b"x" * (hop.MAX_REPLY + 1) + b'"}'
    asked = _opener(hop, monkeypatch, raw)
    body, status = _send(hop, sender)
    assert status == 502 and "could not be read" in body["error"], body
    assert "over %d bytes" % hop.MAX_REPLY in body["error"]
    assert asked == [hop.MAX_REPLY + 1]


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_that_arrives_in_pieces_is_read_no_further_than_one_byte_past_the_limit(hop, sender, monkeypatch):
    raw = b'{"outcome": "answered", "hops": [], "pad": "' + b"x" * (2 * hop.MAX_REPLY) + b'"}'
    asked = _opener(hop, monkeypatch, raw)
    reply = hop.urllib.request.urlopen(None)
    counted, served = reply.read, []

    def read(size=-1):
        out = counted(min(size, 600000) if size >= 0 else 600000)
        served.append(len(out))
        return out
    reply.read = read
    body, status = _send(hop, sender)
    assert status == 502 and "over %d bytes" % hop.MAX_REPLY in body["error"], body
    assert sum(served) == hop.MAX_REPLY + 1, (sum(served), asked)


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_one_byte_over_the_limit_after_a_full_read_is_refused(hop, sender, monkeypatch):
    head, tail = b'{"outcome": "answered", "hops": [], "pad": "', b'"} '
    raw = head + b"x" * (hop.MAX_REPLY + 1 - len(head) - len(tail)) + tail
    _opener(hop, monkeypatch, raw)
    reply = hop.urllib.request.urlopen(None)
    counted, sizes = reply.read, iter([hop.MAX_REPLY])

    def read(size=-1):
        return counted(min(size, next(sizes, size)))
    reply.read = read
    body, status = _send(hop, sender)
    assert status == 502 and "over %d bytes" % hop.MAX_REPLY in body["error"], body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_at_the_size_limit_is_read(hop, sender, monkeypatch):
    head, tail = b'{"outcome": "answered", "hops": [], "pad": "', b'"}'
    _opener(hop, monkeypatch, head + b"x" * (hop.MAX_REPLY - len(head) - len(tail)) + tail)
    _, status = _send(hop, sender)
    assert status == 200


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_nested_past_the_limit_is_refused(hop, sender, monkeypatch):
    depth = hop.MAX_JSON_DEPTH + 1
    _opener(hop, monkeypatch, b'{"a": ' + b"[" * depth + b"]" * depth + b"}")
    body, status = _send(hop, sender)
    assert status == 502 and "nested too deeply" in body["error"], body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_that_is_not_json_is_not_called_unreachable(hop, sender, monkeypatch):
    _opener(hop, monkeypatch, b"<html>oops</html>")
    body, status = _send(hop, sender)
    assert status == 502 and "not readable as JSON" in body["error"] and "unreachable" not in body["error"], body


@pytest.mark.parametrize("raw", [b"[]", b'"ok"', b"3"])
def test_a_front_door_answering_with_a_non_object_is_recorded_as_answering(egress, monkeypatch, raw):
    """Refused as not an object, and recorded as reached: the delivery is a
    refusal, not an unreachable front door."""
    _opener(egress, monkeypatch, raw)
    body, status = _send(egress, "ask_model")
    assert status == 502 and "not a JSON object" in body["error"], body
    assert body["front_door_answered"] is True
    assert egress._delivery(body, status, True) == (True, "refused")


def test_the_front_door_answering_unreadably_is_recorded_as_answering(egress, monkeypatch):
    _opener(egress, monkeypatch, b"<html>oops</html>")
    body, _ = _send(egress, "ask_model")
    assert body["front_door_answered"] is True


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
@pytest.mark.parametrize("code,expected", [(400, 400), (403, 403), (499, 499), (500, 502), (503, 502), (504, 502)])
def test_a_4xx_from_the_next_hop_is_passed_on_and_a_5xx_becomes_502(hop, sender, code, expected, monkeypatch):
    import io
    import urllib.error
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")

    def refuse(req, timeout=None):
        raise urllib.error.HTTPError("http://next-hop:3000", code, "no", {}, io.BytesIO(b'{"hops": []}'))
    monkeypatch.setattr(hop.urllib.request, "urlopen", refuse)
    _, status = _send(hop, sender)
    assert status == expected


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_hop_with_no_next_hop_configured_says_so_and_sends_nothing(hop, sender, monkeypatch):
    monkeypatch.setattr(hop, "NEXT_HOP", "")
    called = []
    monkeypatch.setattr(hop.urllib.request, "urlopen", lambda req, timeout=None: called.append(1))
    body, status = _send(hop, sender)
    assert status == 500 and body.get("error") == "no next hop configured" and not called, body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_an_error_reply_over_the_size_limit_is_read_no_further(hop, sender, monkeypatch):
    import io
    import urllib.error
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")
    asked = []

    class Recording(io.BytesIO):
        def read(self, size=-1):
            asked.append(size)
            return super().read(size)

        def read1(self, size=-1):
            asked.append(size)
            return super().read1(size)
    stream = Recording(b'{"outcome": "answered", "hops": [], "pad": "' + b"x" * (hop.MAX_REPLY + 1) + b'"}')

    def refuse(req, timeout=None):
        raise urllib.error.HTTPError("http://next-hop:3000", 403, "no", {}, stream)
    monkeypatch.setattr(hop.urllib.request, "urlopen", refuse)
    body, status = _send(hop, sender)
    assert status == 403 and "pad" not in body, body
    assert asked == [hop.MAX_REPLY + 1]


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_whose_reading_fails_is_unreadable_not_unreachable(hop, sender, monkeypatch):
    import http.client
    for fault in (ConnectionResetError("reset"), http.client.IncompleteRead(b"{")):
        _opener(hop, monkeypatch, b"")

        def broken(size=-1, fault=fault):
            raise fault
        monkeypatch.setattr(hop.urllib.request, "urlopen",
                            lambda req, timeout=None: _Broken(broken))
        body, status = _send(hop, sender)
        assert status == 502 and "could not be read" in body["error"], body
        assert "unreachable" not in body["error"] and type(fault).__name__ in body["error"], body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_an_error_reply_whose_reading_fails_keeps_its_status(hop, sender, monkeypatch):
    import http.client
    import urllib.error
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")

    class Cut:
        def read(self, size=-1):
            raise http.client.IncompleteRead(b'{"hops": [')

        def close(self):
            pass

    def refuse(req, timeout=None):
        raise urllib.error.HTTPError("http://next-hop:3000", 403, "no", {}, Cut())
    monkeypatch.setattr(hop.urllib.request, "urlopen", refuse)
    _, status = _send(hop, sender)
    assert status == 403


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_still_arriving_at_the_hop_timeout_is_refused(hop, sender, monkeypatch):
    import time
    monkeypatch.setattr(hop, "TIMEOUT", 0.3)

    left = [40]

    def drip(size=-1):
        time.sleep(0.05)
        left[0] -= 1
        return b" " if left[0] >= 0 else b""
    _opener(hop, monkeypatch, b"")
    monkeypatch.setattr(hop.urllib.request, "urlopen", lambda req, timeout=None: _Broken(drip))
    started = time.monotonic()
    body, status = _send(hop, sender)
    assert status == 502 and "within 0.3 s" in body["error"], body
    assert "unreachable" not in body["error"], body
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_next_hop_that_sends_no_status_line_is_left_at_the_hop_timeout(hop, sender, monkeypatch):
    import time
    monkeypatch.setattr(hop, "TIMEOUT", 0.3)
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")

    def silent(req, timeout=None):
        time.sleep(3)
        raise TimeoutError
    monkeypatch.setattr(hop.urllib.request, "urlopen", silent)
    started = time.monotonic()
    body, status = _send(hop, sender)
    assert status == 502 and "did not answer within 0.3 s" in body["error"], body
    assert time.monotonic() - started < 1.8


class _Broken:
    status = 200

    def __init__(self, read):
        self.read = read

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.mark.parametrize("hop", ["permissions", "tool_integrity", "layers", "egress"], indirect=True)
def test_a_reply_read_stops_at_its_deadline(hop):
    import time

    class Drip:
        left = 40

        def read(self, size=-1):
            time.sleep(0.05)
            self.left -= 1
            return b" " if self.left >= 0 else b""
    started = time.monotonic()
    with pytest.raises(hop.UnreadableReply, match="not finished within"):
        hop._read_reply(Drip(), time.monotonic() + 0.3)
    assert time.monotonic() - started < 1.8


@pytest.mark.parametrize("hop", ALL, indirect=True)
def test_a_hop_waits_for_the_next_only_for_the_time_it_has_left(hop, monkeypatch):
    """With TIMEOUT 3 s and 2.7 s already spent, a silent call is left after
    about 0.3 s, not after a fresh TIMEOUT."""
    monkeypatch.setattr(hop, "TIMEOUT", 3.0)
    started = time.monotonic()
    body, status = hop._within_timeout(lambda arg: time.sleep(4), None, {"error": "late"},
                                       started - 2.7)
    took = time.monotonic() - started
    assert (body, status) == ({"error": "late"}, 502)
    assert took < 2.0, f"the hop waited {took:.2f} s of the 0.3 s it had left"


@pytest.mark.parametrize("hop", ALL, indirect=True)
def test_a_hop_hands_the_thread_exactly_the_time_it_has_left(hop, monkeypatch):
    """The wait is the time left (TIMEOUT less what this hop already spent),
    measured on the value handed to Thread.join."""
    waits = []
    real = hop.threading.Thread

    class Recording(real):
        def join(self, timeout=None):
            waits.append(timeout)
            return super().join(0)
    monkeypatch.setattr(hop.threading, "Thread", Recording)
    monkeypatch.setattr(hop, "TIMEOUT", 10.0)
    monkeypatch.setattr(hop.time, "monotonic", lambda: 100.0)
    hop._within_timeout(lambda arg: None, None, {"error": "late"}, 96.0)
    assert waits == [6.0], waits


@pytest.mark.parametrize("hop", ALL, indirect=True)
def test_a_call_whose_thread_cannot_start_is_answered_as_not_sent(hop, monkeypatch):
    class Refused(hop.threading.Thread):
        def start(self):
            raise RuntimeError("can't start new thread")
    monkeypatch.setattr(hop.threading, "Thread", Refused)
    called = []
    body, status = hop._within_timeout(called.append, "x", {"error": "late"})
    assert (body["sent"], status, called) == (False, 502, []) and "can't start new thread" in body["error"], body


def test_a_request_egress_has_no_thread_to_send_is_not_recorded_as_out_of_time(egress, monkeypatch):
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline=None: (
        {"hop": "egress", "verdict": "allow", "decision": "clean", "reason": "no_identifier_found"}, True))
    monkeypatch.setattr(egress, "ask_model", lambda *a, **k: (
        {"error": "the request could not be sent: can't start new thread", "sent": False}, 502))
    body = json.dumps({"prompt": "hello", "framing": ["note"]}).encode()
    record = json.loads(_http(egress, "POST", "/v1/act", body)[2])["hops"][0]
    assert (record["verdict"], record["reason"], record["framing_withheld"], record["framing_delivered"]) == (
        "deny", "no_thread_to_send_with", "egress could not send it", False), record


@pytest.mark.parametrize("hop", ["permissions", "tool_integrity", "layers", "egress"], indirect=True)
def test_an_exception_inside_the_timed_call_reaches_the_caller(hop):
    class Boom(Exception):
        pass

    def call(arg):
        raise Boom(arg)
    with pytest.raises(Boom, match="x"):
        hop._within_timeout(call, "x", {"error": "late"})
    assert hop._within_timeout(lambda arg: (arg, 200), "y", {"error": "late"}) == ("y", 200)


def test_delivery_is_unknown_when_egress_stopped_waiting(egress):
    assert egress._delivery({"front_door_unknown": True}, 502, True) == (None, "no_answer")
    assert egress._delivery({"front_door_unknown": True}, 502, False) == (False, "no_answer")
    assert egress._delivery({}, 200, True) == (True, "answered")
    assert egress._delivery({"front_door_answered": True}, 502, True) == (True, "refused")
    assert egress._delivery({}, 502, True) == (False, "unreachable")
    assert egress._delivery({}, 200, False) == (False, "answered")
    assert egress._delivery({}, 399, True) == (True, "answered")
    assert egress._delivery({}, 400, True) == (False, "unreachable")
    assert egress._delivery({}, 404, True) == (False, "unreachable")
    assert egress._delivery({"front_door_answered": True}, 403, False) == (False, "refused")


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_hop_counts_its_own_work_against_its_timeout_and_sends_nothing_late(hop, sender, monkeypatch):
    import time
    monkeypatch.setattr(hop, "TIMEOUT", 0.3)
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")
    called = []
    monkeypatch.setattr(hop.urllib.request, "urlopen", lambda req, timeout=None: called.append(1))
    body, status = getattr(hop, sender)({"prompt": "hello"}, time.monotonic() - 0.5)
    assert status == 502 and body.get("sent") is False and not called, body


def test_a_front_door_that_does_not_answer_in_time_is_marked_unknown(egress, monkeypatch):
    import time
    monkeypatch.setattr(egress, "TIMEOUT", 0.3)
    monkeypatch.setattr(egress, "NEXT_HOP", "http://front-door:3000/v1/chat")

    def silent(req, timeout=None):
        time.sleep(2)
        raise TimeoutError
    monkeypatch.setattr(egress.urllib.request, "urlopen", silent)
    body, status = egress.ask_model({"message": "hi"})
    assert status == 502 and body.get("front_door_unknown") is True, body


@pytest.mark.parametrize("path,calls", [
    ("services/permissions/wrapper.py", ["forward"]),
    ("services/tool-integrity/wrapper.py", ["forward"]),
    ("services/layers/wrapper.py", ["forward"]),
    ("services/egress/wrapper.py", ["ask_model", "decide"]),
])
def test_each_handler_hands_its_arrival_time_on(path, calls):
    import ast
    from pathlib import Path
    tree = ast.parse((Path(__file__).resolve().parents[1] / path).read_text(encoding="utf-8"))
    handler = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "Handler")
    do_post = next(n for n in handler.body if isinstance(n, ast.FunctionDef) and n.name == "do_POST")
    first = do_post.body[0]
    assert ast.unparse(first) == "arrived = time.monotonic()", ast.unparse(first)
    for name in calls:
        uses = [c for c in ast.walk(do_post) if isinstance(c, ast.Call)
                and getattr(c.func, "id", None) == name]
        # The last argument is `arrived` itself, or egress's screening
        # deadline counted from it.
        expected = "arrived + SCREEN_SECONDS" if name == "decide" else "arrived"
        assert uses and all(ast.unparse(c.args[-1]) == expected
                            for c in uses), (name, [ast.unparse(c) for c in uses])
    bound = [t for n in ast.walk(do_post) for t in getattr(n, "targets", [getattr(n, "target", None)])
             if isinstance(t, ast.Name) and t.id == "arrived"]
    assert len(bound) == 1, "arrived is bound again in do_POST"


#: A request each forwarding hop's own decide() allows.
_ALLOWED = {"subject": "support_agent", "purpose": "customer_remediation", "tool": "read_record",
            "resource": "order/4471", "arguments": {"record_id": "4471"},
            "prompt": "What is the status of order 4471?", "request_id": "r1"}


@pytest.mark.parametrize("hop", FORWARDING, indirect=True)
def test_each_forwarding_handler_sends_on_no_more_than_it_received(hop, monkeypatch):
    """Through the real Handler, with decide() allowing: the bytes a hop puts
    on the wire to the next hop carry none of its own records and are no
    larger than the body it was sent."""
    record = {"hop": hop.HOP, "verdict": "allow", "message": "m" * 300}
    shapes = {"permissions": lambda env: (record, True, []),
              "tool-integrity": lambda env: (record, True),
              "layers": lambda env: (record, True, dict(env))}
    monkeypatch.setattr(hop, "decide", shapes[hop.HOP])
    if hop.HOP == "permissions":
        # Its audit write reaches the upstream broker, which tests/ stubs.
        monkeypatch.setattr(hop, "record_chain", lambda envelope, hops, **given: None)
    sent = []

    def urlopen(req, timeout=None):
        sent.append(req.data)
        return _Reply(b'{"outcome": "answered", "hops": []}')
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")
    monkeypatch.setattr(hop.urllib.request, "urlopen", urlopen)
    raw = json.dumps(_ALLOWED).encode("utf-8")
    with _serving(hop) as address:
        conn = socket.create_connection(address, timeout=5)
        try:
            conn.sendall(b"POST /v1/act HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n"
                         b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(raw), raw))
            reply = b""
            while chunk := conn.recv(65536):
                reply += chunk
        finally:
            conn.close()
    reply_body = json.loads(reply.split(b"\r\n\r\n", 1)[1])
    assert len(sent) == 1, f"nothing was sent on: {reply_body}"
    on_wire = json.loads(sent[0])
    assert not on_wire.get("hops"), on_wire.get("hops")
    assert len(sent[0]) <= len(raw), (len(sent[0]), len(raw))
    assert reply_body["hops"][0]["hop"] == hop.HOP and reply_body["hops"][0]["verdict"] == "allow"


def test_a_request_egress_has_no_time_to_send_is_its_own_refusal(egress, monkeypatch):
    import http.server
    import json
    import threading
    import urllib.request
    monkeypatch.setattr(egress, "TIMEOUT", 0)
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline=None: (
        {"hop": "egress", "verdict": "allow", "decision": "clean", "reason": "no_identifier_found"}, True))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), egress.Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        replies = []
        for framing in (["note"], ["y" * 2001], []):
            body = json.dumps({"prompt": "hello", "framing": framing}).encode()
            req = urllib.request.Request("http://127.0.0.1:%d/v1/act" % server.server_address[1], data=body,
                                         headers={"content-type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                replies.append(json.loads(r.read(1 << 20)))
    finally:
        server.shutdown()
        server.server_close()
    # Framing that was never built was not withheld for want of time.
    assert [r["hops"][0].get("framing_withheld") for r in replies] == [
        "egress had no time left to send it", "framing_exceeds_2000_utf16_units", None], replies
    reply = replies[0]
    hops = reply["hops"]
    assert [h["hop"] for h in hops] == ["egress"], hops
    assert hops[0]["decision"] == "cannot_send" and hops[0]["reason"] == "no_time_left_to_send", hops
    assert hops[0]["framing_delivered"] is False and "no time" in hops[0]["framing_withheld"], hops


@pytest.mark.parametrize("hop,sender", [("egress", "ask_model"), ("layers", "forward"),
                                        ("tool_integrity", "forward"), ("permissions", "forward")])
def test_a_gate_that_raises_refuses_and_forwards_nothing(hop, sender, request, monkeypatch):
    """Permissions' refusal also writes its chain record to the upstream
    audit log; that write is replaced here by a no-op."""
    import http.server
    import json
    import threading
    import urllib.request
    module = request.getfixturevalue(hop)

    def failing_decide(*args, **kwargs):
        raise RuntimeError("decision failed")

    def forwards(*args, **kwargs):
        raise AssertionError("a gate that raised forwarded the request")
    monkeypatch.setattr(module, "decide", failing_decide)
    monkeypatch.setattr(module, sender, forwards)
    if hop == "permissions":
        monkeypatch.setattr(module, "record_chain", lambda *a, **k: None)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        body = json.dumps({"prompt": "hello", "tool": "read_record"}).encode()
        req = urllib.request.Request("http://127.0.0.1:%d/v1/act" % server.server_address[1], data=body,
                                     headers={"content-type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            reply = json.loads(r.read(1 << 20))
    finally:
        server.shutdown()
        server.server_close()
    assert reply["outcome"] == "denied", reply
    record = reply["hops"][-1]
    assert record["verdict"] == "deny" and record["decision"] == "gate_error", record
    assert record["reason"].endswith("_raised_RuntimeError"), record


@pytest.mark.parametrize("hop", ["egress", "layers", "tool_integrity", "permissions"])
@pytest.mark.parametrize("given", ["1_0", "+5", "\u0665", "-1", "x", "\u00b2"])
def test_a_content_length_that_is_not_ascii_digits_is_refused(hop, given, request):
    import http.client
    import http.server
    import threading
    module = request.getfixturevalue(hop)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        conn.putrequest("POST", "/v1/act")
        conn.putheader("content-type", "application/json")
        # The server reads header bytes as Latin-1: "\u00b2" (a digit to
        # str.isdigit, not to int) arrives as itself, "\u0665" as its UTF-8 bytes.
        sent = given if max(map(ord, given)) < 256 else given.encode("utf-8").decode("latin-1")
        conn.putheader("content-length", sent)
        conn.endheaders()
        reply = conn.getresponse()
        body = reply.read(1 << 16)
    finally:
        server.shutdown()
        server.server_close()
    assert reply.status == 400 and b"not a non-negative integer" in body, (hop, given, reply.status, body)


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
@pytest.mark.parametrize("error", ["ConnectionResetError", "RemoteDisconnected", "TimeoutError"])
def test_a_next_hop_that_drops_or_outwaits_the_connection_did_not_answer(hop, sender, error, monkeypatch):
    import builtins
    import http.client
    kind = getattr(http.client, error, None) or getattr(builtins, error)
    monkeypatch.setattr(hop, "NEXT_HOP", "http://next-hop:3000/v1/act")

    def urlopen(req, timeout=None):
        raise kind("gone")
    monkeypatch.setattr(hop.urllib.request, "urlopen", urlopen)
    body, status = _send(hop, sender)
    named = "front door" if sender == "ask_model" else "next hop"
    assert status == 502 and body["error"] == "%s did not answer: %s" % (named, error), body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_that_is_not_utf8_is_not_json(hop, sender, monkeypatch):
    _opener(hop, monkeypatch, b'{"hops": [], "x": "\xff\xfe"}')
    body, status = _send(hop, sender)
    assert status == 502 and "not readable as JSON" in body["error"], body


@pytest.mark.parametrize("hop,sender", SENDERS, indirect=["hop"])
def test_a_reply_the_parser_cannot_recurse_through_is_not_json(hop, sender, monkeypatch):
    _opener(hop, monkeypatch, b'{"hops": []}')

    def loads(*a, **k):
        raise RecursionError("deep")
    monkeypatch.setattr(hop.json, "loads", loads)
    body, status = _send(hop, sender)
    assert status == 502 and "not readable as JSON" in body["error"], body
