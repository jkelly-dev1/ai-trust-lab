"""The inter-hop forward body is UTF-8, not \\uXXXX escapes.

Every hop re-encodes the envelope before handing it on. With `json.dumps`'s
default `ensure_ascii=True`, each non-ASCII character is written as
`\\uXXXX`. That is six bytes for a BMP character UTF-8 writes in two or
three, and twelve for an astral one UTF-8 writes in four. The body would grow
at every hop, and the next hop's MAX_BODY would refuse a request that is
within every documented ceiling.

At the documented ceilings (prompt 3,500 UTF-16 units, 4,096 carried code
points, all U+1F600) the client body is 23,558 bytes. The same object
re-encoded with ensure_ascii=True is 70,326 bytes, over a MAX_BODY of 65,536.

These tests pin the four inter-hop forward bodies. The four client-facing
response bodies are out of scope: no hop's MAX_BODY applies to them, and
SAMPLE_RUN.md records their bytes.
"""
import json

import pytest

# (fixture name, function that sends to the next hop)
HOPS = [
    ("permissions", "forward"),
    ("tool_integrity", "forward"),
    ("layers", "forward"),
    ("egress", "ask_model"),      # egress's next hop is the front door
]

ASTRAL = "\U0001F600"            # code points 1, UTF-16 units 2, UTF-8 bytes 4
BMP = "\u00fc"                   # code points 1, UTF-16 units 1, UTF-8 bytes 2


@pytest.fixture
def hop(request):
    return request.getfixturevalue(request.param)


def _capture(monkeypatch, module, sender, payload):
    """Call the hop's sender and return the bytes it put on the wire.

    Each wrapper calls `urllib.request.urlopen(...)` and looks the name up on
    the module object at call time. The patch is applied to that same module
    object, which is the binding the wrapper resolves.
    """
    seen = {}

    class _Resp:
        status = 200

        def read(self, size=-1):
            out, self.rest = getattr(self, "rest", b'{"ok": true}'), b""
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            """Do not swallow an exception raised inside the `with`.

            Spelled out because `return False` alone is the shape a killed
            mutation run leaves behind, and `stub-left` cannot tell a
            deliberate context-manager protocol from an abandoned stub.
            """
            return False

    def fake_urlopen(req, *a, **k):
        seen["body"] = req.data
        return _Resp()

    # NEXT_HOP is unset under test and every sender returns early without
    # it, which would leave the capture empty. The assertion on `seen` makes
    # an empty capture fail, since otherwise any encoding would pass.
    monkeypatch.setattr(module, "NEXT_HOP", "http://next-hop.test/v1/act")
    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    getattr(module, sender)(payload)
    assert "body" in seen, (
        "urlopen was never called, so this test captured nothing and would "
        "pass no matter how the body is encoded")
    return seen["body"]


@pytest.mark.parametrize("hop,sender", HOPS, indirect=["hop"])
def test_forward_body_is_utf8_not_ascii_escaped(hop, sender, monkeypatch):
    """The raw characters go on the wire; the \\uXXXX escape does not.

    The test asserts the absence of the escape as well as the presence of the
    character. A body that decodes to the character proves nothing, because
    `json.loads` restores an escaped body too. The escape must be gone from
    the bytes.
    """
    body = _capture(monkeypatch, hop, sender,
                    {"prompt": ASTRAL * 4, "note": BMP * 4})

    assert ASTRAL.encode("utf-8") in body, (
        "the astral character is not on the wire as UTF-8, so the hop is "
        "still escaping it")
    assert BMP.encode("utf-8") in body
    # The escaped forms must be absent. They are built here and not written
    # as literals, because a `\\uXXXX` typed into a source file is decoded by
    # whatever writes the file, and the pattern would become the character.
    escaped = json.dumps({"prompt": ASTRAL, "note": BMP},
                         ensure_ascii=True).encode("ascii")
    surrogate = b"\\u" + ASTRAL.encode("utf-16-be").hex()[:4].encode("ascii")
    bmp_escape = b"\\u" + ("%04x" % ord(BMP)).encode("ascii")
    assert surrogate in escaped and bmp_escape in escaped, (
        "the escape patterns this test looks for are not the ones "
        "ensure_ascii=True actually produces, so the assertion below would "
        "pass against an escaped body")
    for esc in (surrogate, surrogate.upper(), bmp_escape, bmp_escape.upper()):
        assert esc not in body, (
            f"{esc!r} is in the forwarded body: this hop still encodes with "
            "ensure_ascii=True, so the body grows at every hop")


@pytest.mark.parametrize("hop,sender", HOPS, indirect=["hop"])
def test_a_lone_surrogate_does_not_kill_the_hop(hop, sender, monkeypatch):
    """The compact encoding must not crash on input UTF-8 cannot carry.

    A lone surrogate is valid JSON and the front door accepts it, so
    `json.loads` hands a hop a `str` holding U+D800, and `.encode("utf-8")`
    refuses a surrogate. The encode runs outside the `try` that wraps the
    request, so an unguarded encode would kill the handler before it answers:
    at permissions the visitor gets nginx's 502, and at a later hop the chain
    ends without that hop's verdict. `utf16_len` uses
    `surrogatepass` against the same failure.

    The test asserts that bytes reached the wire. A hop that swallowed the
    error and forwarded nothing would pass a bare "does not raise" check.
    """
    lone = json.loads('{"prompt": "hi \\ud800 there"}')
    body = _capture(monkeypatch, hop, sender, lone)
    assert body, "nothing was put on the wire"
    # the escaped form is what UTF-8 cannot carry, so it is what must appear
    assert rb"\ud800" in body.lower(), body[:120]
    # the next hop must still be able to parse it, so the fallback is
    # lossless
    assert json.loads(body.decode("utf-8")) == lone


@pytest.mark.parametrize("hop,sender", HOPS, indirect=["hop"])
def test_forward_body_still_round_trips(hop, sender, monkeypatch):
    """Changing the encoding must not change the meaning."""
    payload = {"prompt": ASTRAL * 4, "note": BMP * 4, "n": 1, "b": True}
    body = _capture(monkeypatch, hop, sender, payload)
    assert json.loads(body.decode("utf-8")) == payload


@pytest.mark.parametrize("hop,sender", HOPS, indirect=["hop"])
def test_the_forwarded_body_is_no_larger_than_what_it_was_given(
        hop, sender, monkeypatch):
    """Re-encoding must not inflate the body.

    At the documented ceilings an escaped re-encoding turns 23,558 bytes into
    70,326 and crosses a 65,536-byte limit. This test asserts the same
    relationship on a small payload, so it pins the property and not the one
    instance.
    """
    payload = {"prompt": ASTRAL * 500, "note": BMP * 500}
    as_sent = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    body = _capture(monkeypatch, hop, sender, payload)
    assert len(body) <= len(as_sent), (
        f"the hop grew the body from {len(as_sent)} to {len(body)} bytes by "
        "re-encoding it")


@pytest.mark.parametrize("hop,sender", HOPS, indirect=["hop"])
def test_the_forwarded_body_has_no_blank_between_its_tokens(hop, sender, monkeypatch):
    """A compact body leaves as compact as it came, a lone surrogate in it or not."""
    for text in ("a, b: c", "\ud800"):
        payload = {"prompt": text, "n": [1] * 50, "o": {"a": 1, "b": 2}}
        body = _capture(monkeypatch, hop, sender, payload)
        assert body == json.dumps(payload, ensure_ascii=text == "\ud800", separators=(",", ":")).encode("utf-8"), body
