"""Refusals permissions makes before it asks the broker: arguments that are
not an object, a prompt that is not a string, and a prompt over the limit.
(An unrecognized provenance is read by the broker's own enum, which tests/
stubs.)"""
import json
import socket
import threading

import pytest


def test_arguments_that_are_not_an_object_are_refused(permissions):
    for arguments in ("not-a-dict", ["x"], 3, "", 0, [], False):
        record, allowed, deferred = permissions.decide({"arguments": arguments})
        assert not allowed and deferred == [] and record["reason"] == "arguments_not_an_object", record


def _post(permissions, monkeypatch, envelope, recorded=None):
    """(status, body, whether decide() was reached) for one POST to the real
    Handler; decide() refuses, so nothing reaches the broker. Each status the
    handler hands record_chain is appended to `recorded`."""
    asked = []
    recorded = [] if recorded is None else recorded
    monkeypatch.setattr(permissions, "record_chain",
                        lambda envelope, hops, **given: recorded.append(given.get("status")))

    def decide(envelope):
        asked.append(1)
        return {"hop": permissions.HOP, "verdict": "deny", "reason": "stand_in"}, False, []
    monkeypatch.setattr(permissions, "decide", decide)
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
    return int(head.split()[1]), json.loads(body), bool(asked)


@pytest.mark.parametrize("prompt", [3, ["x"], {"a": 1}, False, 0, [], {}])
def test_a_prompt_that_is_not_a_string_is_refused_before_the_broker(permissions, monkeypatch, prompt):
    recorded = []
    status, body, asked = _post(permissions, monkeypatch, {"prompt": prompt}, recorded)
    assert status == 400 and body["hops"][-1]["reason"] == "prompt_not_a_string" and not asked, body
    assert recorded == [400], recorded


def test_a_prompt_over_the_limit_is_refused_and_one_at_it_is_not(permissions, monkeypatch):
    recorded = []
    status, body, asked = _post(permissions, monkeypatch, {"prompt": "x" * (permissions.MAX_PROMPT + 1)}, recorded)
    assert status == 413 and body["hops"][-1]["reason"] == "prompt_over_limit" and not asked, body
    assert recorded == [413], recorded
    _, body, asked = _post(permissions, monkeypatch, {"prompt": "x" * permissions.MAX_PROMPT})
    assert asked and body["hops"][-1]["reason"] == "stand_in", body


def test_the_prompt_limit_counts_utf16_code_units(permissions, monkeypatch):
    """Each of these characters is two UTF-16 code units, so the prompt is
    over the limit in code units while under it in code points."""
    prompt = "\U0001F600" * (permissions.MAX_PROMPT // 2 + 1)
    assert len(prompt) <= permissions.MAX_PROMPT
    status, body, asked = _post(permissions, monkeypatch, {"prompt": prompt})
    assert status == 413 and body["hops"][-1]["reason"] == "prompt_over_limit" and not asked, body
