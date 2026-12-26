"""Every hop reads the same MAX_BODY, and the edge admits no more than that.

`layers.decide()` refuses a transformed body larger than the next hop will
read, and it uses its own `MAX_BODY` as a stand-in for egress's. The stand-in
holds only while the constants agree. With a lower egress limit, layers
forwards a body that egress rejects as raw bytes, egress records no verdict,
and the chain answers a bare 413 in place of the named refusal. With a higher
one, layers refuses by name requests that egress would accept.

These tests are the only code that compares one hop's constant with
another's.
"""
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
HOPS = ["permissions", "tool_integrity", "layers", "egress"]


@pytest.fixture
def hop(request):
    return request.getfixturevalue(request.param)


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_every_hop_declares_a_max_body(hop):
    assert isinstance(getattr(hop, "MAX_BODY", None), int), (
        "a hop with no MAX_BODY reads an unbounded request body")
    assert hop.MAX_BODY > 0


def test_all_four_hops_agree_on_max_body(permissions, tool_integrity, layers,
                                         egress):
    """Assert the agreement that layers' body guard relies on."""
    seen = {
        "permissions": permissions.MAX_BODY,
        "tool-integrity": tool_integrity.MAX_BODY,
        "layers": layers.MAX_BODY,
        "egress": egress.MAX_BODY,
    }
    assert len(set(seen.values())) == 1, (
        f"the hops disagree about MAX_BODY: {seen}. layers refuses a "
        "transformed body against its OWN limit as a stand-in for the next "
        "hop's; if they differ, that refusal is either too strict or lets "
        "through a body the next hop will reject with no verdict of its own")


def test_all_four_hops_agree_on_max_json_depth(permissions, tool_integrity, layers, egress):
    """A body one hop parses is not refused unread by the next one."""
    seen = {hop.HOP: hop.MAX_JSON_DEPTH for hop in (permissions, tool_integrity, layers, egress)}
    assert len(set(seen.values())) == 1, seen


def test_each_hop_names_itself_as_compose_names_its_service(permissions, tool_integrity, layers, egress):
    """The page and the corpus script find a hop's record by this name."""
    import re
    compose = (REPO / "compose.yml").read_text(encoding="utf-8")
    services = set(re.findall(r"^  ([a-z][a-z-]*):\n", compose, re.M))
    for hop in (permissions, tool_integrity, layers, egress):
        assert hop.HOP in services, (hop.HOP, sorted(services))
    assert [h.HOP for h in (permissions, tool_integrity, layers, egress)] == \
        ["permissions", "tool-integrity", "layers", "egress"]


def test_the_edge_admits_no_more_than_a_hop_will_read(layers):
    """nginx is the only hop exposed to the host, so it is the first bound.

    The limit is parsed from nginx.conf, so the test holds no second copy of
    the figure that could drift from the config.
    """
    conf = (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8")
    code = re.sub(r"#[^\n]*", "", conf)
    # Every declaration, at any level: one inside a location applies to that
    # location and would admit more there than the server-level figure.
    found = re.findall(r"client_max_body_size\s+(\S+?)\s*;", code)
    assert found, "nginx.conf declares no client_max_body_size"
    sizes = []
    for value in found:
        m = re.fullmatch(r"(\d+)([kKmM]?)", value)
        assert m, f"client_max_body_size {value!r} is not a size this test reads"
        sizes.append(int(m.group(1)) * {"": 1, "k": 1024, "m": 1048576}[m.group(2).lower()])
    assert len(set(sizes)) == 1, f"nginx.conf sets the body limit to {found}"
    stated = re.search(r"^\| Body size \| (\d+) KB at the edge \|", (REPO / "README.md").read_text(encoding="utf-8"), re.M)
    assert stated and sizes[0] == int(stated.group(1)) * 1024, "README's body-size row is not nginx's limit"
    size = sizes[0]
    assert size <= layers.MAX_BODY, (
        f"the edge admits {size} bytes but a hop reads at most "
        f"{layers.MAX_BODY}: a request the edge accepts would be refused "
        "downstream as a raw body, with no verdict from the gate that "
        "refused it")


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_every_hop_refuses_json_nested_past_its_depth_before_parsing(hop):
    """Nesting is measured on the raw body, before the parser recurses, and a
    bracket inside a string is not nesting."""
    limit = hop.MAX_JSON_DEPTH
    assert not hop.nesting_exceeds(b"[" * limit + b"]" * limit)
    assert hop.nesting_exceeds(b"[" * (limit + 1) + b"]" * (limit + 1))
    assert not hop.nesting_exceeds(b'{"a": "' + b"[" * (limit * 4) + b'"}')
    assert not hop.nesting_exceeds(b'{"a": "\\\"' + b"[" * (limit * 4) + b'"}')
    assert hop.nesting_exceeds(b'{"a": "x"' + b', "b": ' + b"{" * (limit + 1))
    assert not hop.nesting_exceeds(b"[" + b"[[]]," * (limit * 4) + b"[]]")
    assert not hop.nesting_exceeds(b"[" + b"{}," * (limit * 4) + b"{}]")
    # An escape in a string before a real nest, and many closed nests before a deep one.
    assert hop.nesting_exceeds(b'{"a": "x\\ny", "b": ' + b"[" * (limit + 1) + b"]" * (limit + 1) + b"}")
    assert hop.nesting_exceeds(b'{"a": ' + b"[]," * 100 + b"[" * (limit + 1) + b"]" * (limit + 1) + b"}")



class _Caught(Exception):
    """json.loads was reached."""


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_every_hop_handler_refuses_a_deeply_nested_body_before_json_loads(hop, monkeypatch):
    """The handler itself applies the nesting guard: a body nested one level
    deeper than the hop's limit, well inside the interpreter's own recursion
    limit, is refused as nested before the parser sees it."""
    import io

    depth = hop.MAX_JSON_DEPTH + 1
    raw = b"[" * depth + b"]" * depth

    def loads(*a, **k):
        raise _Caught()
    monkeypatch.setattr(hop.json, "loads", loads)
    handler = hop.Handler.__new__(hop.Handler)
    handler.path = "/v1/act"
    handler.headers = {"content-length": str(len(raw))}
    handler.rfile = io.BytesIO(raw)
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    handler.do_POST()
    assert sent == [(400, {"error": "body is nested too deeply to read"})], sent


def _scopes(code, directive):
    """The enclosing block headers of each `directive` in nginx text."""
    out, stack, start = [], [], 0
    for m in re.finditer(r"[{};]", code):
        stmt = code[start:m.start()].strip()
        if m.group() == "{":
            stack.append(" ".join(stmt.split()))
        elif m.group() == "}":
            stack.pop()
        elif re.match(rf"{directive}\b", stmt):
            out.append(tuple(stack))
        start = m.end()
    return out


def test_the_body_limit_applies_to_the_run_route():
    """A limit set only inside another location leaves POST /v1/act at
    nginx's own default of 1 MB."""
    code = re.sub(r"#[^\n]*", "", (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8"))
    scopes = _scopes(code, "client_max_body_size")
    assert scopes, "nginx.conf declares no client_max_body_size"
    for scope in scopes:
        assert scope in (("http", "server"), ("http", "server", "location = /v1/act")), scope
    assert ("http", "server") in scopes or ("http", "server", "location = /v1/act") in scopes


@pytest.mark.parametrize("path, headers, body, status, error", [
    ("/v1/other", {"content-length": "2"}, b"{}", 404, "not found"),
    ("/v1/act", {"content-length": str(65537)}, b"", 413, "body too large"),
    ("/v1/act", {"content-length": "5"}, b"nope!", 400, "body cannot be read as JSON"),
    ("/v1/act", {"content-length": "2"}, b"[]", 400, "body is not an object"),
])
def test_layers_refuses_each_unreadable_request_before_deciding(layers, path, headers, body, status, error):
    """The layers handler answers each request it cannot read with its own
    status, and a body one byte over MAX_BODY is refused without being read."""
    import io
    assert layers.MAX_BODY == 65536
    handler = layers.Handler.__new__(layers.Handler)
    handler.path = path
    handler.headers = headers
    handler.rfile = io.BytesIO(body)
    sent = []
    handler._send = lambda s, payload: sent.append((s, payload))
    handler.do_POST()
    assert sent == [(status, {"error": error})], sent


@pytest.mark.parametrize("hop", HOPS, indirect=True)
@pytest.mark.parametrize("path, headers, body, status, error", [
    ("/v1/other", {"content-length": "2"}, b"{}", 404, "not found"),
    ("/v1/act", {"content-length": str(65537)}, b"", 413, "body too large"),
    ("/v1/act", {"content-length": "-1"}, b"", 400, "content-length is not a non-negative integer"),
    ("/v1/act", {"content-length": "5"}, b"nope!", 400, "body cannot be read as JSON"),
    ("/v1/act", {"content-length": "2"}, b"[]", 400, "body is not an object"),
])
def test_every_hop_refuses_each_unreadable_request_before_deciding(hop, path, headers, body, status, error):
    """Each hop's handler answers a request it cannot read with its own
    status, and a body one byte over MAX_BODY is refused without being read."""
    import io
    handler = hop.Handler.__new__(hop.Handler)
    handler.path = path
    handler.headers = headers
    handler.rfile = io.BytesIO(body)
    sent = []
    handler._send = lambda s, payload: sent.append((s, payload))
    handler.do_POST()
    assert sent == [(status, {"error": error})], sent


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_every_hop_reads_a_body_of_exactly_max_body(hop, monkeypatch):
    """MAX_BODY is the largest body a hop reads: one of exactly that size
    reaches decide()."""
    import io

    class _Decided(BaseException):
        """decide() was reached; raised past the handler's own except Exception."""
    raw = b'{"prompt": "hi"}' + b" " * (hop.MAX_BODY - 16)
    assert len(raw) == hop.MAX_BODY

    def decide(*a, **k):
        raise _Decided()
    monkeypatch.setattr(hop, "decide", decide)
    handler = hop.Handler.__new__(hop.Handler)
    handler.path = "/v1/act"
    handler.headers = {"content-length": str(len(raw))}
    handler.rfile = io.BytesIO(raw)
    sent = []
    handler._send = lambda s, payload: sent.append((s, payload))
    with pytest.raises(_Decided):
        handler.do_POST()
    assert sent == [], sent


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_every_hop_answers_a_parser_recursion_error_as_too_deeply_nested(hop, monkeypatch):
    """A body that reaches the parser and makes it recurse too deeply is
    refused as nested, not answered with a crash."""
    import io
    raw = b"[" * 30000 + b"]" * 30000
    monkeypatch.setattr(hop, "nesting_exceeds", lambda body: False)
    handler = hop.Handler.__new__(hop.Handler)
    handler.path = "/v1/act"
    handler.headers = {"content-length": str(len(raw))}
    handler.rfile = io.BytesIO(raw)
    sent = []
    handler._send = lambda s, payload: sent.append((s, payload))
    handler.do_POST()
    assert sent == [(400, {"error": "body is nested too deeply to read"})], sent
