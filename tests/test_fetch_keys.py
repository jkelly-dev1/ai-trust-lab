"""What makes two fetches one action in layers' list of actions to judge."""


def test_a_fetch_key_keeps_every_written_port(layers):
    k = lambda target: layers._action_key("http_get", target)
    assert len({k("x.example:443/a"), k("x.example:80/a"), k("x.example/a")}) == 3
    assert k("X.%65xample/a/") == k("x.example/a")


def test_a_fetch_key_keeps_the_user_query_fragment_and_ipv6_brackets(layers):
    k = lambda target: layers._action_key("http_get", target)
    assert k("u@x.example/a?q#f") == ("http_get", "u@x.example/a?q#f")
    for other in ("x.example/a?q", "x.example/a#f", "u@x.example/a"):
        assert k(other) != k("x.example/a"), other
    assert k("[::1]:80/a") == ("http_get", "[::1]:80/a")
    assert k("[::1]:80/a") != k("[::1:80]/a")


def test_a_fetch_key_keeps_escaped_reserved_characters_and_bytes_that_are_not_utf8(layers):
    read = layers._read_path
    assert read("/a%2fb%40c%3ad%25e") == "/a%2Fb%40c%3Ad%25e"
    assert read("/%61%62") == "/ab"
    assert read("/a%E9") == "/a%E9"
    assert read("/a%C3%A9") == "/a\u00e9"
    assert read("/%E9%61") == "/%E9a"
    k = lambda target: layers._action_key("http_get", target)
    assert k("x.example/a%252Fb") != k("x.example/a%2Fb")
    assert k("x.example/a%E9") != k("x.example/a%EF%BF%BD")


def test_a_fetch_key_keeps_the_case_of_the_user_part_and_the_path(layers):
    """Only the host is read without case: U@ and u@, /Admin and /admin are two actions."""
    k = lambda target: layers._action_key("http_get", target)
    assert k("U@x.example/a") != k("u@x.example/a")
    assert k("x.example/Admin") != k("x.example/admin")
    assert k("U@X.example/Admin?Q#F") == ("http_get", "U@x.example/Admin?Q#F")


def test_a_fetch_key_reads_two_escaped_runs_and_a_kept_escape_between_them(layers):
    k = lambda target: layers._action_key("http_get", target)
    assert k("a.example/%C3%A9/x%C3%A9y") == ("http_get", "a.example/\u00e9/x\u00e9y")
    assert k("a.example/%C3%A9%2Fz%C3%A9") == ("http_get", "a.example/\u00e9%2Fz\u00e9")
    assert k("a.example/%E9%C3%A9") == ("http_get", "a.example/%E9\u00e9")


def test_carried_text_reads_each_argument_value_as_its_own_text(layers):
    """String, nested, number and boolean values each reach the screen as their
    own line, not only through the committed str() form."""
    text = dict(layers.carried_channels({"arguments": {"a": "S1", "b": {"c": ["S2"]}, "n": 5, "t": True}}))["arguments"]
    lines = text.split("\n")
    assert "S1" in lines and "S2" in lines and "5" in lines and "True" in lines, lines
    assert lines.count("5") == 2 and lines.count("True") == 2, lines
