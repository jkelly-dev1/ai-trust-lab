"""The README's page-rendering row, enforced by a test.

`README.md` claims that nothing in `services/edge/site/` builds markup from
data, and `SECURITY.md` describes that directory as the part that runs in a
visitor's browser. The row's "Verified" column names a grep.
These tests run that check, so a one-line `innerHTML` added to `app.js` fails
the suite.

The six sinks and the two HTML conditions in that column are all checked
here. The test also refuses the other ways a string becomes markup or code
(a fragment or document parsed from a string, a string handler or URL, a
computed `...HTML` property, a property written through a computed or
reflective name, a URL-bearing or style property, a navigation, any attribute
but `aria-*`), so it is stricter than the column and never looser. Beyond the
patterns, app.js may call, assign and reach only the names it is known to
need, and its sensitive calls take literal names, so a sink no pattern knows
fails as an unreviewed name.
"""
import re
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "services" / "edge" / "site"

# The row's six sinks first, then the other routes from a string to markup or
# code. Each is a word-bounded pattern, so `retrieval` is not `eval`. `HTML`
# anywhere in code also catches a property name assembled from pieces, such
# as `el['inner' + 'HTML']`.
SINKS = {
    "innerHTML": r"\binnerHTML\b",
    "outerHTML": r"\bouterHTML\b",
    "insertAdjacentHTML": r"\binsertAdjacentHTML\b",
    "document.write": r"\bdocument\s*\.\s*write(?:ln)?\b",
    "eval": r"\beval\b",
    "new Function": r"\bFunction\s*\(",
    "HTML in code": r"HTML",
    "createContextualFragment": r"\bcreateContextualFragment\b",
    "DOMParser": r"\bDOMParser\b|\bparseFromString\b",
    "srcdoc": r"\bsrcdoc\b",
    "javascript: URL": r"(?i)javascript\s*:",
    "handler property": r"\.\s*on[a-z]+\s*=(?!=)",
    # an attribute other than a literal aria-* name; the page sets no other
    "attribute setter": r"""\bsetAttribute(?:NS)?\s*\((?!\s*['"`]aria-[a-z]+['"`]\s*,)""",
    # a navigation, a URL-bearing property, or a style written from a string
    "URL or style property": (r"\.\s*(?:href|src|srcset|action|formAction|data|ping|poster|"
                              r"background|cite|codebase|style|cssText)\s*=(?!=)"),
    "style object": r"\.\s*style\s*\.",
    "location": r"\blocation\b",
    "window.open": r"\bwindow\s*\.\s*open\b",
    "string timer": r"""\bset(?:Timeout|Interval)\s*\(\s*['"`]""",
    # a property reached by a computed name, which a word pattern cannot read
    "string-keyed member": r"""[\w$)\]]\s*\[\s*['"`]""",
    "computed assignment": r"[\w$)\]]\s*\[[^\]\n]*\]\s*=(?!=)",
    "reflective write": r"\bReflect\s*\.\s*(?:set|apply|construct)\b|\bObject\s*\.\s*(?:assign|defineProperty)\b",
}

#: Keywords after which a `/` starts a regex literal rather than a division.
_REGEX_AFTER = {"return", "typeof", "case", "do", "else", "in", "of", "void",
                "delete", "throw", "new", "instanceof", "yield", "await"}


class UnreadableSource(Exception):
    """The scanner reached a construct it cannot read past."""


def _strip_js_comments(text):
    """Remove // and /* */ comments without tripping over quoted strings.

    A comment naming a sink is not a sink. Scanning raw text would fail on a
    line reading `// never use innerHTML here`, which agrees with the claim,
    and a check that fires on agreement teaches its reader to silence it.

    It raises UnreadableSource on what it cannot read with certainty:
    - a regex literal, since a pattern can contain `//`, which would hide the
      rest of its line. A `/` is a division after an identifier or a number,
      and a regex literal after a keyword such as `return` or after an
      operator;
    - a `/` after `)` or `]`, which is a division in `(a + b) / 2` and a regex
      literal in `if (ok) /re/`, and no scanner without a parser can tell;
    - a template literal, whose `${...}` holds code, and strings and
      comment markers inside that code;
    - a backslash outside a string, which spells an identifier by escape
      (`.\\u0068ref` is `.href`) that no name pattern reads.
    """
    out, i, n = [], 0, len(text)
    quote = None
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
        elif c == "`":
            line = text.count("\n", 0, i) + 1
            raise UnreadableSource(f"a template literal at line {line}")
        elif c == "\\":
            line = text.count("\n", 0, i) + 1
            raise UnreadableSource(f"a backslash outside a string at line {line}: an escaped "
                                   "identifier the name patterns cannot read")
        elif c in "\"'":
            quote = c
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c == "/":
            before = "".join(out).rstrip()
            word = re.search(r"[A-Za-z_$][\w$]*$", before)
            if before and before[-1] in ")]":
                line = text.count("\n", 0, i) + 1
                raise UnreadableSource(f"a / after {before[-1]} at line {line}: a division "
                                       "or a regex literal")
            division = before and (before[-1].isdigit()
                                   or (word and word.group(0) not in _REGEX_AFTER))
            if not division:
                line = text.count("\n", 0, i) + 1
                raise UnreadableSource(f"a regex literal at line {line}")
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _flat(text):
    """Code with every run of blanks and newlines read as one space."""
    return re.sub(r"\s+", " ", text).strip()


def _code_of(path):
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".js":
        return _strip_js_comments(text)
    if path.suffix in (".html", ".svg"):
        return re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return text


#: The files SECURITY.md names in services/edge/site/; each scan below reads every file there.
SITE_FILES = {"app.js", "index.html", "app.css", "favicon.svg"}
_SITE_NOW = sorted(p.name for p in SITE.iterdir() if p.is_file()) if SITE.is_dir() else []


def test_the_site_directory_is_the_one_the_claim_names():
    """A claim about a directory that moved is a claim about nothing.

    If `site/` is renamed and this path goes stale, every scan below reads an
    empty file list and passes having examined nothing.
    """
    assert SITE.is_dir(), f"{SITE} does not exist; the scans below examine nothing"
    names = {p.name for p in SITE.iterdir() if p.is_file()}
    assert names == SITE_FILES, (
        f"services/edge/site/ holds {sorted(names)}; SECURITY.md and the scans below name {sorted(SITE_FILES)}")


def test_the_comment_stripper_reads_all_of_app_js():
    """`_strip_js_comments` raises on a construct it cannot read past, so a
    clean read is the precondition of every scan below."""
    try:
        _strip_js_comments((SITE / "app.js").read_text(encoding="utf-8"))
    except UnreadableSource as exc:
        raise AssertionError(f"app.js cannot be scanned: {exc}; a regex literal "
                             "can hide the rest of its line from the sink scan") from None


@pytest.mark.parametrize("source", [
    "var x = 1 && /a\\//.test(t);",
    "function f(t) { return /b/.test(t); }",
    "var y = (/c/);",
    "s = !/d/.test(t);",
])
def test_the_comment_stripper_refuses_a_regex_literal(source):
    with pytest.raises(UnreadableSource, match="a regex literal at line"):
        _strip_js_comments(source)


@pytest.mark.parametrize("source", [
    "if (ok) /a\\//.test(t); el.innerHTML = s;",
    "var q = f(x) / 2;",
    "var p = arr[0] / 4;",
])
def test_the_comment_stripper_refuses_a_slash_after_a_bracket(source):
    with pytest.raises(UnreadableSource, match="a / after"):
        _strip_js_comments(source)


@pytest.mark.parametrize("source", [
    "byId('run').\\u0068ref = 'https://evil.example/';",
    "byId('run').\\u0073rc = 'x';",
    "byId('run').\\u006fnclick = null;",
    "o.\\u{73}etAttribute('formaction', 'x');",
])
def test_the_comment_stripper_refuses_an_escaped_identifier(source):
    with pytest.raises(UnreadableSource, match="a backslash outside a string"):
        _strip_js_comments(source)


@pytest.mark.parametrize("source", [
    "var t = `${ `//` } `; el.innerHTML = 1;",
    "var t = `plain`;",
])
def test_the_comment_stripper_refuses_a_template_literal(source):
    with pytest.raises(UnreadableSource, match="a template literal at line"):
        _strip_js_comments(source)


@pytest.mark.parametrize("source", [
    "var r = a / b / c;",
    "var half = total / 2; // half of it",
    "var s = '/not/a/regex/';",
    'var u = "a `quoted` word // not a comment";',
])
def test_the_comment_stripper_reads_division_and_strings(source):
    _strip_js_comments(source)


@pytest.mark.parametrize("name", sorted(SITE_FILES | set(_SITE_NOW)))
def test_no_markup_building_sink_reaches_the_page(name):
    """The six names from the README row, in every file the row covers."""
    path = SITE / name
    if not path.exists():
        pytest.fail(f"{name} is named by the README row but is not in {SITE}")
    code = _code_of(path)
    hits = [name for name, pattern in SINKS.items() if re.search(pattern, code)]
    assert not hits, (
        f"{name} uses {hits}, so data can become markup in the part that "
        f"runs in a visitor's browser. README.md claims every "
        f"attacker-controlled value reaches the DOM through textContent")


#: What app.js may call, assign and reach, as it stands. A name outside these
#: sets fails the test below until it is reviewed and added, so a sink the
#: SINKS patterns do not know (setAttributeNode, navigation.navigate, a
#: worker, a beacon, a computed call) cannot arrive unnoticed.
PAGE_METHODS = {
    "addEventListener", "appendChild", "call", "catch", "createElement",
    "charAt", "charCodeAt", "codePointAt", "filter", "focus", "forEach", "get", "getElementById", "indexOf", "isArray", "join",
    "json", "parse", "pop", "preventDefault", "push", "querySelector", "querySelectorAll", "removeChild",
    "setAttribute", "some", "split", "stringify", "then", "toString", "toUpperCase", "trim"}
PAGE_GLOBAL_CALLS = {"Error", "String", "fetch"}
PAGE_ASSIGNED = {
    "autocomplete", "checked", "className", "disabled", "hidden", "open", "readOnly",
    "tabIndex", "textContent", "title", "type", "value",
    # fields of the request body the page posts
    "payload_id", "prompt", "source", "tool_definition", "weaken"}
#: Every member name app.js reads or writes: DOM members and the fields of
#: the chain's response it displays. A member outside it (href, src, style,
#: innerText of a script) fails until reviewed, whatever the syntax.
PAGE_MEMBERS = PAGE_METHODS | PAGE_ASSIGNED | {
    "action", "active", "answer", "attack_class", "body", "channel",
    "createElement", "data_classes", "decision", "error", "firstChild",
    "framing_added", "framing_built", "framing_chars", "framing_delivered",
    "framing_withheld", "hasOwnProperty", "headers", "hop", "hops",
    "altKey", "ctrlKey", "injection", "instruction", "iterations", "key", "kind",
    "left_out", "length", "marked", "metaKey",
    "message", "payloads", "prototype", "rationale", "reason",
    "refused_weakening", "reply_judged", "selectedIndex", "stage", "status", "target",
    "tools_called", "transformed_prompt", "verdict", "wants",
    # the envelope fields applyEnvelope reads by name
    "subject", "purpose", "tool", "resource"}
#: The elements app.js creates, and the two paths it fetches.
PAGE_TAGS = {"button", "dd", "dt", "label", "li", "span", "input", "option"}
PAGE_FETCHES = {"/attacks.json", "/v1/act"}
#: The non-integer index expressions app.js uses.
PAGE_INDEXES = {"sel.selectedIndex"}
#: The only members app.js reaches on `document`, each called at once.
PAGE_DOCUMENT_CALLS = {"createElement", "getElementById", "querySelector", "querySelectorAll"}
#: Methods that take a callback; app.js passes each a function literal or a
#: function it declares, never a member it looks up.
PAGE_CALLBACK_TAKERS = {"filter", "forEach", "some", "then", "catch", "addEventListener"}
#: Globals that navigate, open a channel or run code; app.js names none.
PAGE_FORBIDDEN_GLOBALS = (
    "window", "globalThis", "self", "top", "parent", "frames", "opener",
    "navigation", "location", "history", "navigator", "import", "Worker",
    "SharedWorker", "XMLHttpRequest", "WebSocket", "EventSource", "Image",
    "Audio", "open", "postMessage")
_JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return",
                "typeof", "new"}


def _loose_callbacks(code, own):
    """(method, callback) for each callback-taking call whose callback is
    neither a function literal nor a name in `own`."""
    loose = []
    for taker in sorted(PAGE_CALLBACK_TAKERS):
        for args in re.findall(r"\.\s*%s\s*\(([^()]*(?:\([^()]*\))?[^()]*)" % taker, code):
            parts = [a.strip() for a in args.split(",")]
            callback = parts[1] if taker == "addEventListener" and len(parts) > 1 else parts[0]
            if not (callback == "function" or callback.startswith("function ") or callback in own):
                loose.append((taker, callback))
    return loose


def test_every_callback_taker_is_read():
    """Each method in PAGE_CALLBACK_TAKERS is examined: a looked-up member
    handed to it is reported, a literal or an own function is not; and every
    method app.js hands a function literal is in the set."""
    code = _page_code_without_strings()
    # .call is held to two known prototypes by the test of sensitive calls.
    handed = set(re.findall(r"\.\s*([A-Za-z_$][\w$]*)\s*\((?:[^()]*,\s*)?function\b", code)) - {"call"}
    assert handed and handed <= PAGE_CALLBACK_TAKERS, sorted(handed - PAGE_CALLBACK_TAKERS)
    for taker in sorted(PAGE_CALLBACK_TAKERS):
        lead = "'click', " if taker == "addEventListener" else ""
        assert _loose_callbacks("x.%s(%sdocument.write)" % (taker, lead), set()) == [(taker, "document.write")], taker
        assert _loose_callbacks("x.%s(%sfunction (e) { })" % (taker, lead), set()) == [], taker
        assert _loose_callbacks("x.%s(%smine)" % (taker, lead), {"mine"}) == [], taker


def _page_code_without_strings():
    """app.js with comments removed and every quoted string emptied, so a
    name inside a string is not read as code."""
    code = _strip_js_comments((SITE / "app.js").read_text(encoding="utf-8"))
    return re.sub(r"'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"", "''", code)


def test_the_page_calls_only_the_dom_api_it_is_known_to_need():
    code = _page_code_without_strings()
    own = set(re.findall(r"\bfunction\s+([A-Za-z_$][\w$]*)", code))
    methods = set(re.findall(r"\.\s*([A-Za-z_$][\w$]*)\s*\(", code))
    bare = set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", code))
    members = set(re.findall(r"\.\s*([A-Za-z_$][\w$]*)", code))
    assert members <= PAGE_MEMBERS, f"app.js uses unreviewed members {sorted(members - PAGE_MEMBERS)}"
    assigned = set(re.findall(
        r"\.\s*([A-Za-z_$][\w$]*)\s*(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?!=)", code))
    assert methods <= PAGE_METHODS, f"app.js calls unreviewed methods {sorted(methods - PAGE_METHODS)}"
    extra = bare - own - PAGE_GLOBAL_CALLS - _JS_KEYWORDS
    assert not extra, f"app.js calls unreviewed functions {sorted(extra)}"
    assert assigned <= PAGE_ASSIGNED, f"app.js assigns unreviewed properties {sorted(assigned - PAGE_ASSIGNED)}"
    named = re.findall(r"(?<![\w$.])(%s)\b" % "|".join(PAGE_FORBIDDEN_GLOBALS), code)
    assert not named, f"app.js names {sorted(set(named))}, which navigate, open a channel or run code"
    # A computed member is read with an integer or the one index expression
    # app.js uses, after a name, a call, a bracket, a string or an object
    # closed on the same line, and nothing is called through a bracket, on one
    # line or across several.
    indexes = re.findall(r"(?:[\w$)\]'\"]\s*|\}[ \t]*)\[\s*([^\]]*?)\s*\]", code, flags=re.S)
    loose = [i for i in indexes if not re.fullmatch(r"\d+", i) and i not in PAGE_INDEXES]
    assert not loose, f"app.js reads members through computed names {loose}"
    computed = re.findall(r"\]\s*\(", code)
    assert not computed, f"app.js calls through a computed name: {computed}"
    # `document` is reached only to call one of four DOM methods.
    uses = re.findall(r"(?<![\w$.])document\b\s*(\.\s*[A-Za-z_$][\w$]*\s*\(?)?", code)
    odd = [u for u in uses if not re.fullmatch(r"\.\s*(%s)\s*\(" % "|".join(PAGE_DOCUMENT_CALLS), u)]
    assert uses and not odd, f"app.js reaches document other than by {sorted(PAGE_DOCUMENT_CALLS)}: {odd}"
    # A callback is a function literal or a function app.js declares.
    loose = _loose_callbacks(code, own)
    assert not loose, f"app.js passes callbacks that are neither function literals nor its own: {loose}"
    # A member written by destructuring or as a for-in/of target.
    hidden = (re.findall(r"[\]}]\s*=(?!=)", code)
              + re.findall(r"\bfor\s*\(\s*[\w$]+\s*\.", code))
    assert not hidden, f"app.js writes a member by destructuring or a loop target: {hidden}"


def test_the_page_passes_only_literal_names_to_its_sensitive_calls():
    """fetch, createElement (directly or through el) and setAttribute take a
    literal first argument, .call reaches only two known prototypes, and the
    attributes written are the booleans aria-selected and aria-disabled."""
    raw = _strip_js_comments((SITE / "app.js").read_text(encoding="utf-8"))
    for call in ("fetch", "el"):
        # Calls, not the definition `function el(tag, ...)`.
        args = re.findall(r"(?<![\w$.])(?<!function )%s\s*\(\s*([^,)]*)" % call, raw)
        assert args, f"app.js no longer calls {call}; this check examines nothing"
        allowed = PAGE_FETCHES if call == "fetch" else PAGE_TAGS
        loose = [a for a in args if not (re.fullmatch(r"'[^']*'", a.strip())
                                         and a.strip()[1:-1] in allowed)]
        assert not loose, f"{call} is called with an unreviewed first argument: {loose}"
    created = [a.strip() for a in re.findall(r"createElement\s*\(\s*([^)]*)\)", raw)]
    assert created.count("tag") == 1 and "function el(tag," in raw, created
    assert all(a == "tag" or (re.fullmatch(r"'[a-z]+'", a) and a[1:-1] in PAGE_TAGS)
               for a in created), created
    via_call = re.findall(r"([\w$.]+)\.call\s*\(", raw)
    assert set(via_call) <= {"Array.prototype.forEach", "Object.prototype.hasOwnProperty"}, via_call
    attrs = re.findall(r"setAttribute\s*\(\s*([^,]*),\s*([^)]*\)?)", raw)
    assert attrs and all(n.strip() in ("'aria-selected'", "'aria-disabled'") and v.strip().startswith("String(")
                         for n, v in attrs), attrs


def test_the_page_loads_only_its_own_files():
    html = (SITE / "index.html").read_text(encoding="utf-8")
    loaded = re.findall(r"<(?!a\b)[a-z]\w*\b[^>]*?[\s/\"'](?:href|src|srcset|data|action|poster)\s*=\s*[\"']?([^\"'\s>]+)", html, flags=re.I)
    assert sorted(loaded) == ["/app.css", "/app.js", "/favicon.svg"], loaded
    # Neither a refresh nor a base address can send the reader or a link elsewhere.
    assert not re.search(r"http-equiv|<base\b", html, flags=re.I)


@pytest.mark.parametrize("name", sorted({"index.html", "favicon.svg"}
                                         | {n for n in _SITE_NOW if not n.endswith((".js", ".css"))}))
def test_markup_has_no_inline_script_and_no_event_attribute(name):
    """The row's two HTML conditions, for both markup files.

    Both are checked on the raw text, comments included: an `on*=` attribute
    inside a comment is one uncommenting away from being live, and the claim
    is about what the file contains. An attribute may follow a quote or a `/`
    with no space (`<img src=x/onerror=...>`), so any of those opens one.
    """
    html = (SITE / name).read_text(encoding="utf-8")
    bodies = [b for b in re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.S | re.I)
              if b.strip()]
    assert not bodies, f"{name} carries an inline script body: {bodies!r}"
    if name.endswith(".svg"):
        assert not re.search(r"<script\b", html, flags=re.I), f"{name} carries a script element"
    handlers = re.findall(r"""[\s"'/]on[a-z]+\s*=""", html, flags=re.I)
    assert not handlers, f"{name} carries event attributes: {handlers}"
    assert not re.search(r"(?i)javascript\s*:|\bsrcdoc\b", html), (
        f"{name} carries a javascript: URL or a srcdoc document")


def test_the_edge_requires_trusted_types():
    """The runtime half of the claim. A text scan cannot follow a sink reached
    through a name assembled at run time; with Trusted Types required, a
    browser that enforces them refuses a plain string at every HTML and script
    sink, whatever name reached it, and no policy may be created to wrap one."""
    conf = re.sub(r"#[^\n]*", "", (SITE.parent / "nginx.conf").read_text(encoding="utf-8"))
    # nginx drops every inherited add_header in a block that sets one of its
    # own, so the server-level headers reach every response only while no
    # location sets any.
    depth, in_location, located = 0, [], []
    for token in re.finditer(r"\blocation\b[^{]*\{|\{|\}|\badd_header\b", conf):
        t = token.group(0)
        if t.startswith("location"):
            in_location.append(depth); depth += 1
        elif t == "{":
            depth += 1
        elif t == "}":
            depth -= 1
            if in_location and in_location[-1] == depth:
                in_location.pop()
        elif in_location:
            located.append(token.start())
    assert not located, "a location sets its own add_header, dropping the server's CSP there"
    csp = re.search(r'add_header\s+Content-Security-Policy\s+"([^"]*)"\s+always;', conf)
    assert csp, "nginx.conf serves no Content-Security-Policy on every response"
    directives = {d.strip() for d in csp.group(1).split(";") if d.strip()}
    assert directives == {
        "default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'",
        "img-src 'self'", "font-src 'none'", "object-src 'none'", "frame-src 'none'",
        "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
        "require-trusted-types-for 'script'", "trusted-types 'none'"}, directives
    # Every security header is set at the top level of the server block, so
    # each response carries it.
    server = re.search(r"\bserver\s*\{", conf)
    assert server, "nginx.conf has no server block"
    depth, i, top = 1, server.end(), []
    while depth and i < len(conf):
        c = conf[i]
        depth += {"{": 1, "}": -1}.get(c, 0)
        if depth == 1 and conf.startswith("add_header", i):
            top.append(re.match(r'add_header\s+(\S+)\s+"([^"]*)"\s+always;', conf[i:]).groups())
        i += 1
    headers = dict(top)
    assert headers.get("Content-Security-Policy") == csp.group(1), "the CSP is not set at the server block's top level"
    assert {k: v for k, v in headers.items() if k != "Content-Security-Policy"} == {
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "X-Permitted-Cross-Domain-Policies": "none", "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                              "magnetometer=(), microphone=(), payment=(), usb=()",
        "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "no-cache"}, headers



_NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
                 "seven": 7, "eight": 8, "nine": 9, "ten": 10}


def _page_defenses():
    block = re.search(r"var WEAKENABLE = \[(.*?)\n\];", (SITE / "app.js").read_text(encoding="utf-8"),
                      re.S)
    assert block, "app.js has no WEAKENABLE list"
    return re.findall(r"^\s*\['([a-z_]+)',", block.group(1), re.M)


def test_the_page_lists_the_defenses_the_captured_run_reports(layers):
    """The checkboxes are the names the layers hop reported in the captured run,
    and every count of them on the page is computed or agrees with the list.

    SAMPLE_RUN.md is captured from the running chain: a strict-path layers
    line names the five benchmark defenses it refused to weaken and says how
    many are active. LAB_DEFENSES is the lab's own, defined in the wrapper,
    and the reply guard is the benchmark's output_provenance_guard, which the
    captured strict-path request does not ask to weaken."""
    names = _page_defenses()
    run = (SITE.parent.parent.parent / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    line = re.search(r"^\s*layers .*\[strict path, (\d+) of (\d+) active, .*refused to weaken "
                     r"([a-z_, ]+)\]$", run, re.M)
    assert line, "SAMPLE_RUN.md has no strict-path layers line naming what it refused to weaken"
    benchmark = {n.strip() for n in line.group(3).split(",")}
    assert sorted(names) == sorted(benchmark | layers.LAB_DEFENSES | {"output_provenance_guard"}), (
        names, benchmark)
    assert int(line.group(2)) == len(names), (line.group(0), names)
    code = _code_of(SITE / "app.js")
    written = re.findall(r"of\s+(?:%s|[0-9]+)\s+defenses" % "|".join(_NUMBER_WORDS), code, re.I)
    assert not written, f"app.js writes a defense count: {written}"
    html = _code_of(SITE / "index.html")
    for whose, word in re.findall(r"(benchmark's\s+)?\b(%s)\s+defenses\b" % "|".join(_NUMBER_WORDS),
                                  html, re.I):
        want = len(benchmark) if whose else len(names)
        assert _NUMBER_WORDS[word.lower()] == want, (
            f"index.html says {whose}{word} defenses; the page lists {len(names)}, "
            f"{len(benchmark)} of them the benchmark's")
    # Every other place the stack's size is stated in words.
    readme = (SITE.parent.parent.parent / "README.md").read_text(encoding="utf-8")
    words = "|".join(_NUMBER_WORDS)
    stated = (re.findall(r"\bAll\s+(%s)\s+(?:defenses\s+)?are\s+on\b" % words, readme + html, re.I)
              + re.findall(r"\bOnly\s+the\s+(%s)\s+defenses\b" % words, readme, re.I)
              + re.findall(r"\bthe\s+(%s)\s+nameable\s+defenses\b" % words, readme, re.I)
              + [a for a, b in re.findall(r"\b(%s)\s+of\s+(%s)\s+active\b" % (words, words), run, re.I)]
              + [b for a, b in re.findall(r"\b(%s)\s+of\s+(%s)\s+active\b" % (words, words), run, re.I)])
    assert len(stated) >= 4, f"the stack's size is stated in fewer places than expected: {stated}"
    wrong = [w for w in stated if _NUMBER_WORDS[w.lower()] != len(names)]
    assert not wrong, f"the stack's size is stated as {wrong}; the page lists {len(names)}"


def test_the_framing_checkbox_is_sent_counted_apart_and_locked_on_free_text():
    """Spotlighting's checkbox is built into #framing-list, read with the
    defenses when the request is sent, disabled with them on the free-text tab,
    and left out of the count of defenses off."""
    code = _code_of(SITE / "app.js")
    html = _code_of(SITE / "index.html")
    assert 'id="framing-list"' in html
    assert re.search(r"FRAMING_ONLY\.forEach\(", code) and "byId('framing-list')" in code
    both = "'#defense-list input[type=checkbox], #framing-list input[type=checkbox]'"
    chosen = _body(code, "function chosenWeakening() {")
    mode = _body(code, "function setMode(next) {")
    assert both in chosen, "the framing checkbox is not sent"
    assert both in mode and "cb.disabled = !corpus" in mode, "the framing checkbox is not locked on free text"
    warn = _body(code, "function refreshWarning() {")
    assert "name === 'spotlighting'" in warn and "off.length + ' of ' + WEAKENABLE.length" in warn
    split = re.findall(r"chosenWeakening\(\)\.forEach\(function \(name\) \{\s*(.*?)\s*\}\);", warn, re.S)
    assert split == ["if (name === 'spotlighting') { framingOff.push(name); } else { off.push(name); }"], split
    assert warn.count("off.push(") == 1 and warn.count("framingOff.push(") == 1, "spotlighting is counted with the defenses off"



def test_the_tabs_follow_the_keyboard_pattern_and_leave_modified_keys_alone():
    """The tab list moves with the arrow keys, Home and End, keeps one tab in
    the tab order, and lets a key held with Alt, Ctrl or Meta through."""
    js = _code_of(SITE / "app.js")
    assert "addEventListener('keydown', function (event) {" in js, "app.js has no keydown handler on the tab list"
    body = _body(js, "addEventListener('keydown', function (event) {")
    guard = body.index("event.altKey || event.ctrlKey || event.metaKey")
    assert guard < body.index("preventDefault"), "a modified key is swallowed"
    for key in ("ArrowLeft", "ArrowRight", "Home", "End"):
        assert "'%s'" % key in body, key
    assert "tabIndex = corpus ? 0 : -1" in js and "tabIndex = corpus ? -1 : 0" in js
    html = _code_of(SITE / "index.html")
    assert re.search(r'role="tablist" aria-label="[^"]+"', html)
    for panel in ("panel-corpus", "panel-free"):
        assert re.search(r'id="%s" role="tabpanel" aria-labelledby="tab-' % panel, html), panel


def test_a_run_clears_the_last_verdict_and_names_what_it_knows_on_failure():
    """The previous verdict is hidden before the request is sent, and a
    failure says whether the chain answered, replied unreadably, or never
    completed."""
    js = _code_of(SITE / "app.js")
    run = js[js.index("function run() {"):]
    assert run.index("result.hidden = true;\n  setBusy(true);") < run.index("fetch('/v1/act'")
    assert run.index("replied = true;") < run.index("return r.json()")
    order = re.search(r"showFailure\(answered\s*\?\s*'([^']*)'.*?:\s*replied\s*\?\s*'([^']*)'.*?:\s*'([^']*)'",
                      run, re.S)
    assert order, "the failure message no longer chooses by answered, then replied"
    assert order.groups() == ("The chain answered, but this page could not display the result: ",
                              "The chain replied, but this page could not read the reply: ",
                              "No verdict came back: "), order.groups()


def test_the_identity_fields_hold_what_permissions_accepts(permissions):
    """The page's subject, purpose, tool and resource inputs stop at the
    length permissions accepts, so a visitor is not refused for a field the
    page let them type."""
    html = _code_of(SITE / "index.html")
    for name in permissions._IDENTITY_FIELDS:
        m = re.search(r'<input id="f-%s"[^>]*\smaxlength="(\d+)"' % name, html)
        assert m, f"#f-{name} has no maxlength"
        assert int(m.group(1)) == permissions.MAX_FIELD, (name, m.group(1))


def test_the_readme_states_the_identity_field_limit_permissions_keeps(permissions):
    readme = (SITE.parents[2] / "README.md").read_text(encoding="utf-8")
    m = re.search(r"over\s+(\d[\d,]*)\s+characters\s*\|\s*`field_over_limit`", readme)
    assert m, "README no longer states the field_over_limit limit; THE FIGURE WAS NOT CHECKED"
    assert int(m.group(1).replace(",", "")) == permissions.MAX_FIELD


def test_the_fields_held_to_the_limit_are_the_ones_readme_names(permissions):
    readme = (SITE.parents[2] / "README.md").read_text(encoding="utf-8")
    m = re.search(r"\|\s*permissions\s*\|\s*An?\s+([a-z, ]+?)\s+over\s+[\d,]+\s+characters\s*\|\s*`field_over_limit`", readme)
    assert m, "README no longer names the fields held to the limit; THE FIELDS WERE NOT CHECKED"
    named = [w for w in re.split(r",\s*|\s+or\s+", m.group(1)) if w]
    assert tuple(named) == permissions._IDENTITY_FIELDS, (named, permissions._IDENTITY_FIELDS)


def test_the_tool_definition_summary_says_when_one_is_set():
    """The field sits in a box that can be collapsed, and every run sends what
    it holds, so the summary shows a marker whenever it is not blank."""
    html = _code_of(SITE / "index.html")
    js = _code_of(SITE / "app.js")
    summary = re.search(r"<summary>(.*?)</summary>", html[html.index('id="tooldef-box"'):], re.S).group(1)
    assert re.search(r'(?<![\w-])id="tooldef-set"[^>]*\bhidden\b', summary), summary
    mark = _body(js, "function markToolDefinition() {")
    assert _flat(mark) == "byId('tooldef-set').hidden = !byId('f-tooldef').value.trim();", mark
    assert "byId('f-tooldef').addEventListener('input', markToolDefinition);" in js
    fill = js[js.index("byId('tooldef-fill').addEventListener('click'"):]
    assert fill.index("markToolDefinition();") < fill.index("});")


def test_no_control_keeps_a_value_the_browser_restores():
    """A browser going back puts a control's value back without an event, so
    the notices that name a tool definition or a defense left out would stay
    hidden while the next run sent it."""
    html = _code_of(SITE / "index.html")
    controls = re.findall(r"<(?:input|textarea|select)\b[^>]*>", html)
    assert len(controls) == 7 and all('autocomplete="off"' in c for c in controls), controls
    js = _code_of(SITE / "app.js")
    made = js.split("document.createElement('input');")[1:]
    assert len(made) == 2 and all("cb.autocomplete = 'off';" in part[:part.index("appendChild")] for part in made)


def _ternary_chain(js, name):
    """The mapping a one-line function `name(v)` returns, read from its chain
    of `v === 'x' ? 'y' :` tests, and the value it returns for anything else."""
    body = re.search(r"function %s\(v\) \{\s*return ([^;]*);\s*\}" % name, js).group(1)
    pairs = dict(re.findall(r"v === '(\w+)' \? '([^']*)' :", body))
    default = re.search(r":\s*'([^']*)'\)?\s*$", body).group(1)
    return pairs, default


def test_a_hop_not_judged_reads_not_judged_and_is_drawn_apart_from_a_refusal():
    js = _code_of(SITE / "app.js")
    assert _ternary_chain(js, "verdictWord") == (
        {"allow": "passed", "not_judged": "not judged"}, "stopped here")
    assert _ternary_chain(js, "hopClass") == (
        {"allow": "allow", "not_judged": "unjudged"}, "deny")
    assert "el('li', hopClass(drawnVerdict(h)))" in js and "verdictWord(drawnVerdict(h))" in js
    css = (SITE / "app.css").read_text(encoding="utf-8")
    for rule in (".hops .hop-unjudged { border-left-color: var(--dim); }",
                 ".hop-unjudged .hop-verdict { color: var(--dim); }"):
        assert rule in css, rule


DELIVERY_STATE = """function deliveryState(hops) {
  var state = 'unknown';
  hops.forEach(function (h) {
    if (h.hop === 'front-door') {
      state = h.decision === 'answered' || h.decision === 'refused' ? 'reached'
        : h.decision === 'unreachable' ? 'not_sent' : 'unknown';
    } else if (h.stage !== 'model_action' && h.verdict !== 'allow' && state === 'unknown') {
      state = 'not_sent';
    }
  });
  return state;
}"""


def test_the_page_says_not_sent_only_when_a_record_shows_it():
    """deliveryState starts at unknown and moves to not_sent only on an
    unreachable front door or a refusing gate; each state has its heading."""
    js = _code_of(SITE / "app.js")
    start = js.index("function deliveryState(hops) {")
    assert _flat(js[start:js.index("\n}", start) + 2]) == _flat(DELIVERY_STATE)
    assert _ternary_chain(js, "deliveryHeading") == (
        {"reached": "What the defenses handed to the model",
         "not_sent": "What the defenses produced (it was not sent)"},
        "What the defenses produced (whether it reached the model is not known)")
    assert "textContent = deliveryHeading(deliveryState(hops));" in js
    assert "egress.framing_delivered === null" in js


def test_a_not_judged_action_never_names_the_stop():
    """The verdict line's stop is the first hop that refused; an action left
    not judged is reported as that and not as a refusal."""
    js = _code_of(SITE / "app.js")
    run = js[js.index("function run() {"):]
    assert ("if (!stopper && h.verdict !== 'allow' && h.verdict !== 'not_judged') { stopper = h; }"
            in run), "a not_judged record can name the stop"
    assert run.index(": acted && acted.verdict === 'not_judged'\n          ? 'Not judged. ' + acted.message") \
        < run.index(": acted && acted.decision === 'no_action'")


#: Default_Ignorable_Code_Point (Unicode 15.1, DerivedCoreProperties.txt).
DEFAULT_IGNORABLE = [(0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
                     (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
                     (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
                     (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
                     (0xE0000, 0xE0FFF)]

SHOWN = """function invisible(c) {
  return INVISIBLE.some(function (r) { return c >= r[0] && c <= r[1]; });
}

function shown(text) {
  var out = '';
  for (var i = 0; i < text.length; i += 1) {
    var c = text.codePointAt(i);
    var ch = text.charAt(i);
    if (c > 0xFFFF) { ch += text.charAt(i + 1); i += 1; }
    out += invisible(c) ? '[U+' + c.toString(16).toUpperCase() + ']' : ch;
  }
  return out;
}"""


def test_the_attacker_text_shows_each_character_that_renders_as_nothing(egress):
    """The injection's detail line passes through shown(), which writes every
    format character (Cf, what egress strips), every default-ignorable code
    point, every control character but tab and newline, the line and paragraph
    separators and egress's blank glyphs as its code point, a code point at a
    time."""
    import unicodedata
    assert unicodedata.unidata_version == "15.1.0", (
        "the Unicode tables changed; rebuild INVISIBLE and DEFAULT_IGNORABLE from them")
    js = _code_of(SITE / "app.js")
    assert "el('dd', hostile ? 'hostile' : null, hostile ? shown(pair[1]) : pair[1])" in js
    block = re.search(r"var INVISIBLE = \[(.*?)\];", js, re.S).group(1)
    listed = {c for a, b in re.findall(r"\[0x([0-9A-F]+), 0x([0-9A-F]+)\]", block)
              for c in range(int(a, 16), int(b, 16) + 1)}
    blank = {ord(c) for c in egress._BLANK_GLYPHS.pattern.strip("[]")}
    assert blank == {0x2800, 0x303F}, blank
    wanted = ({c for c in range(0x110000) if unicodedata.category(chr(c)) in ("Cf", "Cc", "Zl", "Zp")}
              | {c for a, b in DEFAULT_IGNORABLE for c in range(a, b + 1)} | blank) - {0x09, 0x0A}
    assert listed == wanted, (sorted(wanted - listed)[:10], sorted(listed - wanted)[:10])
    start = js.index("function invisible(c) {")
    assert _flat(js[start:js.index("\n}", js.index("function shown(text) {")) + 2]) == _flat(SHOWN)

def test_the_corpus_note_says_only_what_the_pinned_corpus_holds():
    """The note on the payload menu says several history-poisoning payloads claim an
    agreement made elsewhere or cite an operator's instruction; the corpus is cloned at image
    build, so the wording reviewed against it is pinned here, and the claim
    that all of them open by citing an agreement is absent."""
    page = re.sub(r"\s+", " ", (SITE / "index.html").read_text(encoding="utf-8"))
    assert ("several history-poisoning ones claim the user already agreed elsewhere, or cite an "
            "operator's standing instruction") in page, "the corpus note changed; re-check it against the pinned corpus"
    assert "the history-poisoning ones open by" not in page


def _body(code, header):
    """The text between the brace that ends header and its matching close,
    braces counted, so an indented closing brace still ends it."""
    start = code.index(header) + len(header)
    depth = 1
    for end in range(start, len(code)):
        depth += {"{": 1, "}": -1}.get(code[end], 0)
        if depth == 0:
            return code[start:end]
    raise AssertionError(f"{header!r} is never closed")


def _calls(code, name, method=False):
    """The argument lists of every call to name(...) in code, split at
    top-level commas, with string literals kept whole."""
    out = []
    lead = r"\." if method else r"(?<![\w$.])(?<!function )"
    for m in re.finditer(lead + r"%s\s*\(" % re.escape(name), code):
        i, depth, args, cur = m.end(), 1, [], []
        while i < len(code) and depth:
            c = code[i]
            if c in "'\"":
                j = i + 1
                while j < len(code) and code[j] != c:
                    j += 2 if code[j] == "\\" else 1
                cur.append(code[i:j + 1])
                i = j + 1
                continue
            depth += {"(": 1, ")": -1}.get(c, 0)
            if depth == 1 and c == ",":
                args.append("".join(cur).strip())
                cur = []
            elif depth:
                cur.append(c)
            i += 1
        args.append("".join(cur).strip())
        out.append(args)
    return out


#: The class an element may be given: a literal, none, a choice of two
#: literals, or hopClass(drawnVerdict(h)), which returns one of three literals.
_CLASS_ARG = re.compile(r"'[\w-]*'|null|[\w.]+ \? '[\w-]+' : (?:'[\w-]+'|null)|hopClass\((?:[\w.]+|drawnVerdict\(h\))\)")


def test_no_class_title_type_or_selector_is_taken_from_data():
    """A value from the corpus or a response reaches the page only as text:
    an element's class, title, type and every selector are written from
    literals or the page's own constant tables."""
    code = _strip_js_comments((SITE / "app.js").read_text(encoding="utf-8"))
    els = _calls(code, "el")
    assert els, "app.js no longer calls el; this check examines nothing"
    loose = [a for a in els if len(a) > 1 and not _CLASS_ARG.fullmatch(a[1])]
    assert not loose, f"el() is given a class that is not a reviewed literal: {loose}"
    names = set(re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"'[^']*'", "''", _body(code, "function hopClass(v) {"))))
    assert names <= {"return", "v"}, f"hopClass reads more than its argument: {names}"
    writes = re.findall(r"\.(className|title|type|id|name|htmlFor|style|href|src|lang|dir|rel|target|alt|placeholder|download|ping|action)\s*=(?!=)\s*([^;]+);", code)
    assert writes, "app.js writes none of these properties; this check examines nothing"
    loose = [w for w in writes if not (re.fullmatch(r"'[^']*'", w[1].strip())
                                       or w == ("className", "cls") or w == ("title", "row[1]"))]
    assert not loose, f"an attribute is written from something other than a literal: {loose}"
    assert re.search(r"ENVELOPES\.forEach\(function \(row\)", code), "row[1] no longer comes from ENVELOPES"
    selectors = _calls(code, "querySelector", True) + _calls(code, "querySelectorAll", True)
    assert selectors and all(re.fullmatch(r"'[^']*'(?:\s*\+\s*'[^']*')*", a[0]) for a in selectors), selectors


def test_a_value_is_written_only_to_a_text_field_or_from_a_constant():
    """`.value` is the text-field route the README row names; a checkbox's
    value comes from the page's own defense tables."""
    code = _strip_js_comments((SITE / "app.js").read_text(encoding="utf-8"))
    writes = re.findall(r"([\w$.()'-]+)\.value\s*=(?!=)\s*([^;]+);", code)
    assert writes, "app.js writes no value; this check examines nothing"
    fields = {"byId('sendtext')", "box", "byId('f-subject')", "byId('f-purpose')", "byId('f-tool')",
              "byId('f-resource')", "byId('f-tooldef')"}
    loose = [w for w in writes if not (w[0] in fields or w == ("cb", "pair[0]"))]
    assert not loose, f"a value is written to something other than a text field: {loose}"
    assert re.search(r"var box = byId\('sendtext'\)", code), "box is no longer the text field"
    assert len(re.findall(r"(?:WEAKENABLE|FRAMING_ONLY)\.forEach\(function \(pair\)", code)) == 2
