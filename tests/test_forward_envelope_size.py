"""A hop's own bookkeeping must not spend the visitor's size budget.

Every hop refuses an inbound body over MAX_BODY. A hop that appended its own
decision record to the envelope it forwards would grow the body by a few
hundred bytes that the documented ceilings do not describe. A request legal at
the edge, which admits exactly MAX_BODY, would then reach the next hop over
its limit. It would be refused as a raw oversized body, with no verdict from
the gate that refused it.

The record is still built, audited and returned to the visitor. It travels on
the response, as the other three hops' records do.
"""
import json

import pytest


def test_the_forwarded_envelope_does_not_carry_this_hop_s_record(permissions,
                                                                 monkeypatch):
    """What goes on the wire is what came in, not what came in plus a record.

    The test asserts on the bytes sent and not on the object, because the
    property is the size of the serialized body.
    """
    seen = {}

    class _Resp:
        status = 200

        def read(self, size=-1):
            out, self.rest = getattr(self, "rest", b'{"outcome": "answered", "hops": []}'), b""
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            """Do not swallow an exception raised inside the `with`.

            Spelled out because `return False` alone is the shape a killed
            mutation run leaves behind, and a stub scanner cannot tell a
            deliberate context-manager protocol from an abandoned stub.
            """
            return False

    def fake_urlopen(req, *a, **k):
        seen["body"] = req.data
        return _Resp()

    monkeypatch.setattr(permissions, "NEXT_HOP", "http://next.test/v1/act")
    monkeypatch.setattr(permissions.urllib.request, "urlopen", fake_urlopen)

    envelope = {"subject": "s", "purpose": "p", "tool": "read_record",
                "resource": "order/1", "arguments": {"record_id": "1"},
                "prompt": "hello", "request_id": "r1",
                "hops": [{"hop": "permissions", "verdict": "allow",
                          "message": "x" * 400}]}
    original = json.loads(json.dumps(envelope))
    permissions.forward(envelope)
    assert "body" in seen, "urlopen was never called; this asserted nothing"

    # nothing downstream reads the record, so it must not be on the wire
    sent = json.loads(seen["body"].decode("utf-8"))
    assert "hops" not in sent or sent["hops"] == [], (
        "this hop's decision record is still traveling forward, where it "
        "spends the next hop's MAX_BODY on bookkeeping the visitor's "
        "documented ceilings do not account for")
    # everything else the visitor sent goes on unchanged, and the caller's
    # own object keeps its record
    assert sent == {k: v for k, v in original.items() if k != "hops"}, sent
    assert envelope == original, "forward() modified the caller's envelope"


def test_a_request_at_the_edge_limit_still_fits_the_next_hop(permissions,
                                                             layers,
                                                             monkeypatch):
    """The boundary, asserted on the bytes `forward()` sends.

    The test drives the hop. Comparing two locally built dicts and asserting
    that removing a key makes one smaller is true of every dict, and it would
    pass with the strip deleted from the hop. This test calls `forward()` and
    asserts on `req.data`.
    """
    seen = {}

    class _Resp:
        status = 200

        def read(self, size=-1):
            out, self.rest = getattr(self, "rest", b'{"outcome": "answered", "hops": []}'), b""
            return out

        def __enter__(self):
            """Return the response object the caller reads."""
            return self

        def __exit__(self, *a):
            """Do not swallow an exception raised inside the `with`."""
            return False

    def fake_urlopen(req, *a, **k):
        seen["body"] = req.data
        return _Resp()

    monkeypatch.setattr(permissions, "NEXT_HOP", "http://next.test/v1/act")
    monkeypatch.setattr(permissions.urllib.request, "urlopen", fake_urlopen)

    # Every hop reads at most MAX_BODY, and the four agree
    # (tests/test_body_limits_agree.py). A request built right up against
    # that limit must still be forwardable, because the hop's own record is
    # bookkeeping and must not spend the visitor's budget.
    assert permissions.MAX_BODY == layers.MAX_BODY
    record = {"hop": "permissions", "verdict": "allow", "message": "y" * 500}

    def build(n):
        return {"request_id": "r1", "prompt": "x" * n,
                "arguments": {"note": "x" * n}, "hops": [record]}

    # The fixture is sized by measuring the serialized body, since JSON
    # overhead is easy to misjudge. A fixture over the limit asserts nothing
    # about the boundary, and the assertions below check both sides. Doubling
    # alone stops near half the limit (n=16,384 is 33,398 bytes against
    # 65,536), where the `<= MAX_BODY` check passes even with the record
    # forwarded. A binary search then finds the largest n that still fits,
    # which is the largest request this hop accepts.
    lo, hi = 1, 1
    while len(json.dumps(build(hi)).encode("utf-8")) <= permissions.MAX_BODY:
        lo, hi = hi, hi * 2
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(json.dumps(build(mid)).encode("utf-8")) <= permissions.MAX_BODY:
            lo = mid
        else:
            hi = mid - 1
    envelope = build(lo)
    incoming = len(json.dumps(envelope).encode("utf-8"))
    assert incoming <= permissions.MAX_BODY, (
        "the fixture is already over the limit, so it tests nothing")
    assert incoming > permissions.MAX_BODY * 0.98, (
        f"the fixture is only {incoming} bytes against a {permissions.MAX_BODY} "
        f"limit, which is not the boundary this test claims to examine")

    permissions.forward(dict(envelope))
    assert "body" in seen, "urlopen was never called; this asserted nothing"
    assert len(seen["body"]) <= permissions.MAX_BODY, (
        f"a request of {incoming} bytes -- legal at this hop -- left it as "
        f"{len(seen['body'])} bytes, over the {permissions.MAX_BODY} the next "
        f"hop reads. The hop's own record is spending the visitor's budget")
    assert len(seen["body"]) < incoming, (
        "the forwarded body is not smaller than what arrived, so the record "
        "is still traveling forward")
