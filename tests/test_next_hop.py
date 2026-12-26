"""checked_next_hop: a next hop that is not http-on-a-host stops the container.

`checked_next_hop` keeps a `file://` or a `gopher://` in NEXT_HOP_URL from
becoming a urlopen at request time. Validating the value at startup makes
that a property of the function and not of its current call sites.

All four hops carry their own copy, and the four must agree. A divergence
would mean one hop in the chain accepts what the others refuse.
"""
import pytest

HOPS = ["egress", "permissions", "tool_integrity", "layers"]


@pytest.fixture
def hop(request):
    return request.getfixturevalue(request.param)


@pytest.mark.parametrize("hop", HOPS, indirect=True)
@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "file://localhost/etc/passwd",   # a host, so only the scheme refuses it
    "gopher://example.test/1",
    "ftp://example.test/x",
    "https://example.test/",        # not http, and the guard says http
    "http:///no-host",              # scheme is right, host is missing
    "http://",
    "not-a-url",
])
def test_a_next_hop_that_is_not_http_on_a_host_refuses_to_start(hop, url):
    """SystemExit and not a return value, because this runs at startup.

    A guard that returned a falsy value would leave the hop running with no
    next hop, which is a container that answers and forwards nowhere.
    """
    with pytest.raises(SystemExit):
        hop.checked_next_hop(url)


@pytest.mark.parametrize("hop", HOPS, indirect=True)
@pytest.mark.parametrize("url", [
    "http://permissions:8000/",
    "http://tool-integrity:8000/decide",
    "http://127.0.0.1:8000/",
    "http://Permissions:8000/Path?Q=1",
    "http://tool-integrity:8000/decide/%2F",
])
def test_an_ordinary_next_hop_is_returned_unchanged(hop, url):
    """The compose-set value must survive byte-for-byte.

    The value builds the forward request, so a guard that returned a
    normalized url would change behavior. A guard approves a value and does
    not rewrite it.
    """
    assert hop.checked_next_hop(url) == url


@pytest.mark.parametrize("hop", HOPS, indirect=True)
def test_an_unset_next_hop_is_allowed_and_is_not_a_url(hop):
    """An empty next hop is accepted and returned as empty, never as a URL.

    Every wrapper has a NEXT_HOP_URL in the shipped compose file. A wrapper
    run without one, as this suite loads them, must still start.
    """
    assert hop.checked_next_hop("") == ""
    assert hop.checked_next_hop(None) == ""
