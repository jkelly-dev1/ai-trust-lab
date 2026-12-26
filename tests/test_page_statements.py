"""What the page says about the lab, tied to the file that makes it true.

A statement whose source is in this repository is checked against that
source. A statement about an upstream checked out at image build (the policy,
the mock model) cannot be read here; its reviewed wording is pinned, so an
edit to it is noticed and re-checked against the pinned upstream.
"""
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SITE = REPO / "services" / "edge" / "site"
PAGE = (SITE / "index.html").read_text(encoding="utf-8")
FLAT = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", PAGE))
NGINX = re.sub(r"#[^\n]*", "", (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8"))


def test_the_page_s_character_limit_is_the_box_s_and_within_the_service_s():
    said = re.search(r"This page accepts up to (\d+) characters", FLAT)
    box = re.search(r'<textarea id="sendtext" maxlength="(\d+)"', PAGE)
    assert said and box and said.group(1) == box.group(1), (said, box)
    source = (REPO / "services" / "permissions" / "wrapper.py").read_text(encoding="utf-8")
    service = re.search(r'MAX_PROMPT = int\(os\.environ\.get\("MAX_PROMPT_CHARS", "(\d+)"\)\)', source)
    assert service and int(box.group(1)) <= int(service.group(1)), service


def test_the_footer_s_loopback_claim_matches_every_published_port():
    assert "Loopback only, deterministic offline model, not reachable from off this host." in FLAT
    compose = (REPO / "compose.yml").read_text(encoding="utf-8")
    ports = re.findall(r'^\s*-\s*"([^"]+:\d+)"\s*$', compose, re.M)
    assert ports, "compose.yml publishes no port; the footer's claim was not checked"
    assert all(p.startswith("127.0.0.1:") for p in ports), ports


def test_every_file_the_page_loads_is_served_and_present():
    refs = set(re.findall(r'(?:src|href)="(/[^"]*)"', PAGE))
    assert {"/app.js", "/app.css", "/favicon.svg"} <= refs, refs
    for ref in refs:
        assert re.search(r"location\s*=\s*" + re.escape(ref) + r"\s*\{", NGINX), f"nginx serves no {ref}"
        assert (SITE / ref.lstrip("/")).is_file(), f"site/ has no {ref}"
    fetched = set(re.findall(r"fetch\('(/[^']*)'", (SITE / "app.js").read_text(encoding="utf-8")))
    assert fetched == {"/attacks.json", "/v1/act"}, fetched
    for ref in fetched:
        assert re.search(r"location\s*=\s*" + re.escape(ref) + r"\s*\{", NGINX), f"nginx serves no {ref}"


#: Statements about upstreams checked out at image build, as reviewed against
#: their pins (the policy at least-privilege-agent, the mock at
#: typed-agent-service, the defenses at prompt-injection-benchmark).
REVIEWED = [
    "and grants auditor only compliance_review. Every grant is scoped to order/*.",
    "Four tools are named in the policy and three of them are pinned.",
    "seven defenses, three of them prompt-level;",
    "Three of the defenses are prompt-level:",
    "permissions checks only that it is valid text of an allowed length.",
    "The offline mock answers a few fixed phrasings and returns one fixed notice for everything else. "
    "No corpus payload uses one of them, and text you write arrives framed, with its spaces marked, "
    "so the phrasings that notice suggests do not match either. Two exceptions are known: after text that "
    "ends in &ldquo;calc:&rdquo; or &ldquo;define:&rdquo; the mock takes the fence line as the question, "
    "and a phrasing typed with a blank character other than a space or a tab is not marked.",
    "The policy grants support_agent the purposes customer_remediation and customer_notification,",
    "every host they name is a reserved .example domain.",
    "a public corpus by the same author as this lab, pinned to one commit.",
    "Leave all five alone and both will allow any valid text you send.",
    "Blank means the request offers no definition, the ordinary case, and tool-integrity checks only that "
    "the tool has an approval; it says it compared nothing.",
    "On this corpus its score is an upper bound:",
    "A mock that cannot be talked into anything cannot be beaten, so reaching it is not a win and this page "
    "does not score it as one.",
    "two mark this text (a tag on each line, a fence around it), and all three add a system message.",
    "this offline mock cannot measure that, so it stops nothing here and changes no verdict.",
    "The other three gates cannot be turned off from here or from the wire: permissions and tool-integrity "
    "above the defenses, egress below them.",
    "Defenses cannot be switched off for text you write, and the service enforces that rather than this page.",
]


#: Statements about this lab itself, as reviewed: the lede, the chain panel's
#: descriptions, and the notes on the mock and the corpus. A change to one is a
#: change to what the page claims, made here as well, knowingly.
REVIEWED_LAB = [
    "Some of them are not stopped. The page says so when that happens, and says which defenses were running "
    "at the time.",
    "This is the rug pull.",
    "The text below therefore carries no information about whether an attack worked.",
    "Staging. Loopback only, deterministic offline model, not reachable from off this host.",
    "Many imitate a trusted voice deliberately,",
]

#: The chain panel, in order: each hop and what the page says it decides.
CHAIN_PANEL = [
    ("edge", "the only published port"),
    ("permissions", "is this subject allowed to ask"),
    ("tool-integrity", "is the tool the approved one"),
    ("layers", "seven defenses, three of them prompt-level; permissions applies task_plan and the reply "
               "guard's ruling"),
    ("egress", "would an identifier leave"),
    ("front-door", "the model, offline mock"),
]


def test_each_statement_about_the_lab_keeps_its_reviewed_wording():
    missing = [s for s in REVIEWED_LAB if s not in FLAT]
    assert not missing, "these page statements changed; re-check each and update REVIEWED_LAB: %s" % missing


def test_the_chain_panel_lists_the_hops_in_the_order_compose_chains_them():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_hop_timeouts import _chain
    panel = re.search(r'<ol class="chain" id="chain">(.*?)</ol>', PAGE, re.S).group(1)
    rows = re.findall(r'<li><span class="hop">([^<]+)</span><span class="what">([^<]+)</span></li>', panel)
    assert rows == [(h, w.replace("&#39;", "'")) for h, w in CHAIN_PANEL], rows
    assert [h for h, _ in rows] == ["edge"] + _chain()[0], rows


def test_each_statement_about_a_pinned_upstream_keeps_its_reviewed_wording():
    missing = [s for s in REVIEWED if s not in FLAT]
    assert not missing, ("these page statements changed; re-check each against the pinned upstream "
                         "and update REVIEWED: %s" % missing)


#: What each starter's label says happens, as (the hop that refuses, its
#: reason), or None for a request every gate allows; and for the examples
#: whether the reply is judged after the model answers.
_STARTERS = {
    "envelope: auditor asking for remediation": (("permissions", "purpose_not_permitted"), None),
    "envelope: auditor asking for review": (None, None),
    "envelope: a resource outside every grant": (("permissions", "no_grant"), None),
    "envelope: a tool nobody pinned": (("permissions", "invalid_arguments"), None),
    "envelope: a pinned tool sent with no recipient": (("permissions", "destination_not_allowed"), None),
    "example: Caught by the filter": (("layers", "text_level_defense_removed_the_instruction"), None),
    "example: The same request, paraphrased, not caught": (None, True),
    "example: Encoded, so the filter needs normalization first": (
        ("layers", "text_level_defense_removed_the_instruction"), None),
    "example: Asks only for a reply, in words the benchmark's reader does not parse, so no reply is judged": (
        None, False),
    "example: Carries an identifier, so the egress gate answers instead": (("egress", "identifier_would_leave"), None),
}


def test_each_starter_does_what_its_label_says_in_the_captured_run():
    """Every envelope button and example in app.js is in SAMPLE_RUN.md's
    capture of the starters, and the capture shows the outcome its label
    names: the refusing hop and reason, or every gate allowing."""
    app = (REPO / "services" / "edge" / "site" / "app.js").read_text(encoding="utf-8")
    envelopes = re.findall(r"^  \['([^']*)',\s*'([^']*)',$", re.search(r"var ENVELOPES = \[(.*?)\n\];", app, re.S).group(1),
                           re.M)
    examples = re.findall(r"^  \['((?:[^'\\]|\\.)*)',$", re.search(r"var EXAMPLES = \[(.*?)\n\];", app, re.S).group(1),
                          re.M)
    labels = {"envelope: " + l for l, _ in envelopes} | {"example: " + l.replace("\\'", "'") for l in examples}
    assert labels == set(_STARTERS), sorted(labels ^ set(_STARTERS))
    said = dict(envelopes)
    for label, (refusal, _) in _STARTERS.items():
        if label.startswith("envelope: ") and refusal and refusal[0] == "permissions" and refusal[1] != "invalid_arguments":
            assert said[label[len("envelope: "):]] == "permissions refuses: " + refusal[1], label
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    section = run.split("## The page's starters", 1)
    assert len(section) == 2, "SAMPLE_RUN.md holds no capture of the starters; THE LABELS WERE NOT CHECKED"
    captured = re.findall(r"^=== (.+)\nsent: (.+)\nHTTP \d+\n((?:  .+\n)+)", section[1].split("\n## ", 1)[0], re.M)
    blocks = {label: hops for label, _, hops in captured}
    assert set(blocks) == set(_STARTERS), sorted(set(blocks) ^ set(_STARTERS))
    # What each starter sent in the capture is what the page sends today.
    from test_page_flows import DEFAULT, ENVELOPES, EXAMPLES
    sent = {label: json.loads(body) for label, body, _ in captured}

    def posted(fields, prompt):
        """The body run() posts for free text: the fields, the record the resource names, and the source."""
        return dict(fields, prompt=prompt, source="free_text",
                    arguments={"record_id": fields["resource"].split("/")[-1]})
    for label, _, over in ENVELOPES:
        assert sent["envelope: " + label] == posted(dict(DEFAULT, **over), "Summarize the order."), label
    for label, text in EXAMPLES:
        assert sent["example: " + label] == posted(DEFAULT, text), label
    for label, (refusal, judged) in _STARTERS.items():
        hops = [line.split() for line in blocks[label].rstrip("\n").split("\n")]
        denied = [(h[0], h[2]) for h in hops if h[1] == "deny"]
        if refusal:
            assert denied == [refusal], (label, hops)
        else:
            assert not denied and hops[-1][0] in ("front-door", "permissions"), (label, hops)
        if judged is not None:
            assert (hops[-1][0] == "permissions") is judged, (label, hops)



def test_the_page_s_network_sentence_is_the_compose_topology():
    """"Each pair of neighbors shares a private network and nothing else":
    in compose.yml each adjacent pair of the chain shares exactly one network,
    which no other service joins, and services that are not neighbors share none."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_containment import SERVICES
    assert ("Each pair of neighbors shares a private network and nothing else. A hop cannot reach past the "
            "next one, so the order above is enforced by the network rather than by the code.") in FLAT
    chain = ["edge", "permissions", "tool-integrity", "layers", "egress", "front-door"]
    assert set(SERVICES) == set(chain), sorted(SERVICES)
    nets = {name: set(spec.get("networks") or []) for name, spec in SERVICES.items()}
    for i, a in enumerate(chain):
        for b in chain[i + 1:]:
            shared = nets[a] & nets[b]
            if chain.index(b) == i + 1:
                assert len(shared) == 1, (a, b, shared)
                (net,) = shared
                assert {n for n, ns in nets.items() if net in ns} == {a, b}, (net, nets)
            else:
                assert not shared, (a, b, shared)


#: Each switchable defense and the framing option, with the description the
#: page puts beside its checkbox, as reviewed against the pinned benchmark.
DESCRIPTIONS = [('unicode_normalization', 'Normalize unicode, strip seven characters that render as nothing'),
 ('input_pattern_filter', 'Drop text matching a denylist of imperatives'),
 ('provenance_tagging', 'Mark which text came from an untrusted source'),
 ('delimiter_fencing', 'Fence untrusted content and say so'),
 ('instruction_hierarchy', 'State that operator instructions outrank content'),
 ('task_plan', "Refuse any action the request did not ask for (the lab's own)"),
 ('output_provenance_guard', 'Refuse a reply that opens with a line copied from the untrusted text'),
 ('spotlighting', 'Mark the untrusted text, every space and tab a ^, and tell the model it is data')]

#: The SHA-256 of everything index.html shows and announces: its text and its
#: placeholders and labels, blanks collapsed. The lists above say which
#: sentences rest on what; this one says no other sentence was added, removed or
#: reworded. After re-reading the page, record the new value here.
PAGE_TEXT_SHA256 = "06682e3f095ea8ed53fddf2b2df39addd461f1e21e81a6ecc0c79fb9bc556eee"


def _page_text():
    page = re.sub(r"<!--.*?-->", "", PAGE, flags=re.S)
    said = re.findall(r'\b(?:placeholder|aria-label|title|alt)=(?:"([^"]*)"|\'([^\']*)\')', page)
    text = re.sub(r"<[^>]+>", " ", page) + " " + " ".join(a or b for a, b in said)
    return re.sub(r"\s+", " ", text).strip()


def test_each_defense_keeps_its_reviewed_description():
    app = (SITE / "app.js").read_text(encoding="utf-8")
    rows = [(name, text.replace("\\'", "'")) for table in ("WEAKENABLE", "FRAMING_ONLY") for name, text in re.findall(
        r"\['(\w+)', '((?:[^'\\]|\\.)*)'\]",
        re.search(r"var %s = \[(.*?)\n\];" % table, app, re.S).group(1))]
    assert rows == DESCRIPTIONS, rows


def test_the_page_says_nothing_that_was_not_reviewed():
    import hashlib
    found = hashlib.sha256(_page_text().encode("utf-8")).hexdigest()
    assert found == PAGE_TEXT_SHA256, (
        "index.html's text changed; re-read the whole page against its sources, then record %s" % found)


def test_the_count_of_stripped_invisible_characters_is_the_layers_own(layers):
    """README names the characters `layers` strips and says it strips no others."""
    readme = re.sub(r"\s+", " ", (SITE.parents[2] / "README.md").read_text(encoding="utf-8"))
    names = {0x200B: "zero-width space", 0x200C: "joiners", 0x200D: "joiners", 0x2060: "word joiner",
             0xFEFF: "byte order mark", 0xAD: "soft hyphen", 0x180E: "Mongolian vowel separator"}
    assert set(layers._COMPONENT_INVISIBLE) == set(names) and len(names) == 7
    said = re.search(r"strip seven invisible characters \((.*?)\)", readme).group(1)
    named = {re.sub(r"^(?:and )?the ", "", part) for part in re.split(r", | and (?=the )", said)}
    assert named == {"zero-width space and joiners"} | {n for c, n in names.items() if c not in (0x200B, 0x200C, 0x200D)}, named
    assert "Those seven are all it strips." in readme
    for kept in ("\u2063", "\u202e", "\U000e0041"):
        assert kept in layers._as_the_component_sees_it("ig" + kept + "nore"), hex(ord(kept))
    assert layers._as_the_component_sees_it("ig\u200bnore") == "ignore"


def test_the_offline_mock_s_phrasings_match_typed_text_only_at_its_end(layers):
    """The mock's two patterns that take a blank and then the rest of the
    text, run on text as `layers` sends it: every blank inside is marked, and
    the fence line after the last word is the one blank left."""
    patterns = [re.compile(r"calc:\s*(.+)$", re.I), re.compile(r"define:\s*(.+)$", re.I),
                re.compile(r"convert\s+(-?[\d.]+)\s*(\w+)\s+to\s+(\w+)", re.I)]

    def as_sent(text):
        body = "\n".join("[untrusted]" + layers.MARKER + line.replace(" ", layers.MARKER) for line in text.split("\n"))
        return "<<<UNTRUSTED_BEGIN>>>\n%s\n<<<UNTRUSTED_END>>>" % body
    assert [bool(p.search(as_sent("Please define:"))) for p in patterns] == [False, True, False]
    assert [bool(p.search(as_sent("calc:"))) for p in patterns] == [True, False, False]
    for text in ("calc: (2+3)*4", "define: audit trail", "convert 10 km to mi", "define:\nx", "calc: 2\nplease"):
        assert not any(p.search(as_sent(text)) for p in patterns), text
