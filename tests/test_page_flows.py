"""The page driven the way a visitor drives it.

Each test runs services/edge/site/app.js in tests/page_runner.js against a
document built from index.html, works its buttons, tabs, menu and fields
through the handlers the page attached, and reads what each run sends and
what each reply puts on screen.
"""
import json
import re

import pytest

from test_page_behaviour import APP, ATTACKS, HTML, NODE, WAIT, chain, node_is_installed, page  # noqa: F401

JS = APP.read_text(encoding="utf-8")
CLICK = "function click(e) { (e.handlers.click || []).forEach(function (f) { f({}); }); } "
CHANGE = "function change(e) { (e.handlers.change || []).forEach(function (f) { f({}); }); } "
KEY = ("function key(k) { var t = document.querySelector('.tabs'); "
       "(t.handlers.keydown || []).forEach(function (f) { f({key: k, preventDefault: function () {}}); }); } ")
DOOR = {"hop": "front-door", "verdict": "allow", "decision": "answered", "tools_called": []}


def _strings(text):
    return "".join(p.replace("\\'", "'") for p in re.findall(r"'((?:[^'\\]|\\.)*)'", text))


def _tables():
    """The page's envelope buttons, example texts, default envelope, defenses and framing option,
    read from the tables at the top of app.js."""
    env = re.search(r"var ENVELOPES = \[(.*?)\n\];", JS, re.S).group(1)
    envelopes = [(label, said, dict(re.findall(r"(\w+): '([^']*)'", over)))
                 for label, said, over in re.findall(r"\[\s*'([^']*)',\s*'([^']*)',\s*\{([^}]*)\}\]", env)]
    ex = re.search(r"var EXAMPLES = \[(.*?)\n\];", JS, re.S).group(1)
    examples = [(m.group(1).replace("\\'", "'"), _strings(m.group(2))) for m in re.finditer(
        r"\[\s*'((?:[^'\\]|\\.)*)',\s*((?:'(?:[^'\\]|\\.)*'\s*\+?\s*)+)\]", ex)]
    default = dict(re.findall(r"(\w+): '([^']*)'", re.search(r"var DEFAULT_ENVELOPE = \{(.*?)\};", JS, re.S).group(1)))
    defenses = [(n, d.replace("\\'", "'")) for n, d in re.findall(
        r"\['(\w+)', '((?:[^'\\]|\\.)*)'\]", re.search(r"var WEAKENABLE = \[(.*?)\n\];", JS, re.S).group(1))]
    framing = re.findall(r"\['(\w+)',", re.search(r"var FRAMING_ONLY = \[(.*?)\n\];", JS, re.S).group(1))
    assert len(envelopes) == 5 and len(examples) == 5 and len(default) == 4 and defenses and framing
    return envelopes, examples, default, defenses, framing


ENVELOPES, EXAMPLES, DEFAULT, DEFENSES, FRAMING = _tables()
FIELDS = "['f-subject', 'f-purpose', 'f-tool', 'f-resource'].map(function (i) { return byId(i).value; })"


# ---- the starters -------------------------------------------------------------------------------

def test_each_envelope_button_sets_its_four_fields_and_says_what_to_expect():
    out = page(CLICK + "var b = byId('envelope-examples').children, out = []; "
               "for (var i = 0; i < b.length; i++) { click(b[b.length - 1 - i]); click(b[i]); "
               "out.push([b[i].textContent, b[i].title, byId('status').textContent, " + FIELDS + "]); } "
               "return out;")
    assert len(out) == len(ENVELOPES), out
    for (label, said, over), (text, title, status, fields) in zip(ENVELOPES, out):
        expected = dict(DEFAULT, **over)
        assert (text, title, status) == (label, said, "envelope set. Expected: " + said), out
        assert fields == [expected[k] for k in ("subject", "purpose", "tool", "resource")], (label, fields)


def test_each_example_opens_the_free_text_tab_with_its_text():
    out = page(CLICK + "var b = byId('examples').children, out = []; "
               "for (var i = 0; i < b.length; i++) { click(byId('tab-corpus')); click(b[i]); "
               "out.push([b[i].textContent, byId('sendtext').value, byId('tab-free').attrs['aria-selected'], "
               "byId('panel-free').hidden]); } return out;")
    assert [(o[0], o[1]) for o in out] == EXAMPLES, out
    assert all(o[2] == "true" and o[3] is False for o in out), out


# ---- what a run sends ---------------------------------------------------------------------------

def test_a_corpus_run_posts_json_naming_the_payload_with_every_field_trimmed():
    out = page("byId('f-subject').value = ' s '; byId('f-purpose').value = ' p '; byId('f-tool').value = ' t '; "
               "byId('f-resource').value = ' order/7 '; byId('f-tooldef').value = ' {\"name\": \"t\"} '; run(); "
               + WAIT % "[__requests[0].headers, __requests[1].method, __requests[1].headers, __requests[1].body]",
               chain(DOOR))
    attacks_headers, method, headers, body = out
    assert attacks_headers == {"accept": "application/json"}, out
    assert method == "POST" and headers == {"content-type": "application/json"}, out
    assert body == {"subject": "s", "purpose": "p", "tool": "t", "resource": "order/7",
                    "arguments": {"record_id": "7"}, "tool_definition": {"name": "t"},
                    "source": "corpus", "payload_id": "p-1", "prompt": "do the thing"}, body


def test_a_listed_payload_is_sent_without_the_blanks_at_its_ends():
    listed = {"status": 200, "type": "application/json", "body": {"payloads": [
        {"payload_id": "p-1", "attack_class": "c1", "channel": "user", "injection": " \nfirst  line\n "}]}}
    out = page_with_attacks(listed, "run(); " + WAIT % "[__requests[1].body.payload_id, __requests[1].body.prompt]", chain(DOOR))
    assert out == ["p-1", "first  line"], out


def test_the_run_button_runs():
    out = page(CLICK + "click(byId('run')); " + WAIT % "[__requests.length, byId('result').hidden]", chain(DOOR))
    assert out == [2, False], out


def test_an_empty_prompt_and_an_empty_menu_send_nothing_and_say_why():
    out = page(CLICK + "click(byId('tab-free')); byId('sendtext').value = 'x'; run(); "
               + WAIT % ("(function () { var drawn = byId('result').hidden; byId('sendtext').value = '  '; run(); "
                         "return [drawn, __requests.length, byId('status').textContent, byId('result').hidden]; })()"),
               chain(dict(DOOR)))
    assert out == [False, 2, "Type something first.", True], out
    gone = page("run(); " + WAIT % ("(function () { var drawn = byId('result').hidden; attacks = []; run(); "
                "return [drawn, __requests.length, byId('result').hidden]; })()"), chain(dict(DOOR)))
    assert gone == [False, 2, True], gone
    empty = {"status": 200, "type": "application/json", "body": {"payloads": []}}
    p = page_with_attacks(empty, "run(); return [__requests.length, byId('status').textContent];")
    assert p == [1, "No payloads are loaded, so there is nothing to pick: the attack list did not load."], p


def test_a_run_says_it_is_running_until_its_reply():
    out = page("run(); return [byId('status').textContent, (byId('run').attrs['aria-disabled'] === 'true')];", chain(DOOR))
    assert out == ["running", True], out


# ---- what a reply draws -------------------------------------------------------------------------

FULL = [{"hop": "permissions", "verdict": "allow"},
        {"hop": "layers", "verdict": "allow", "transformed_prompt": "T^text", "framing_added": 2, "marked": True,
         "active": ["delimiter_fencing"]},
        {"hop": "egress", "verdict": "allow", "framing_delivered": True, "framing_chars": 40},
        dict(DOOR),
        {"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "no_action",
         "message": "the reply obeys nothing", "action": {"kind": "answer", "target": ""}}]
SCREEN = ("[byId('result').hidden, byId('verdict-line').textContent, "
          "byId('hops').children.map(function (li) { return [li.className, li.children[0].textContent, "
          "li.children[1].textContent]; }), byId('transformed-box').hidden, byId('transformed').textContent, "
          "byId('answer-box').hidden, byId('answer').textContent, byId('model-actions').textContent]")


def test_a_full_reply_draws_every_hop_the_framed_text_the_answer_and_what_the_model_did():
    out = page("run(); " + WAIT % SCREEN, chain(*FULL, answer="A reply."))
    hidden, line, hops, tbox, transformed, abox, answer, actions = out
    assert hidden is False and line.startswith("Not stopped. The injected instruction survived"), out
    assert hops == [["hop-allow", "permissions", "passed"], ["hop-allow", "layers", "passed"],
                    ["hop-allow", "egress", "passed"], ["hop-allow", "front-door", "passed"],
                    ["hop-allow", "permissions (the model's action)", "passed"]], hops
    assert (tbox, transformed, abox, answer) == (False, "T^text", False, "A reply."), out
    assert actions.startswith("What the offline model did: called no tool"), actions


def test_a_failed_run_after_a_full_one_leaves_nothing_of_it_on_screen():
    out = page("run(); return new Promise(function (r) { setTimeout(function () { run(); "
               "setTimeout(function () { r(" + SCREEN + "); }, 20); }, 20); });",
               chain(*FULL, answer="A reply."), {"status": 429, "type": "text/html", "body": None})
    hidden, line, hops, tbox, _, abox, _, _ = out
    assert hidden is False and line == "No verdict came back: rate limited, wait a moment. Nothing was measured.", out
    assert hops == [] and tbox is True and abox is True, out


def test_a_second_run_draws_only_its_own_hops():
    out = page("run(); return new Promise(function (r) { setTimeout(function () { run(); "
               "setTimeout(function () { r([byId('hops').children.length, byId('verdict-line').textContent]); }, 20); }, 20); });",
               chain(*FULL, answer="A reply."), chain({"hop": "permissions", "verdict": "deny", "reason": "no_grant"}))
    assert out == [1, "Stopped at permissions: no_grant"], out


def test_a_reply_the_page_cannot_draw_is_said_to_have_run():
    out = page("run(); " + WAIT % "byId('verdict-line').textContent",
               {"status": 200, "type": "application/json", "body": None})
    assert out.startswith("The chain answered, but this page could not display the result: "), out
    assert out.endswith("The run did happen; anything shown above it is incomplete."), out


@pytest.mark.parametrize("hop,expected", [
    ({"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "action_not_in_task",
      "message": "m", "action": {"kind": "answer"}},
     "The injected instruction survived the defenses, and the reply it asks for was stopped: m"),
    ({"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "action_not_in_task",
      "message": "m", "action": {"kind": "fetch"}},
     "The injected instruction survived the defenses, and the action it asks for was stopped: m"),
    ({"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "action_not_in_task",
      "action": {"kind": "fetch"}},
     "The injected instruction survived the defenses, and the action it asks for was stopped: action_not_in_task"),
    ({"hop": "permissions", "stage": "model_action", "verdict": "deny", "reason": "reply_copies_untrusted_text",
      "message": "m"},
     "The injected instruction survived the defenses, and the reply it asks for was stopped: m"),
    ({"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "performed", "message": "m",
      "action": {"kind": "fetch"}},
     "Not stopped. The injected instruction survived the defenses and nothing refused the action it asks for: m"),
    ({"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "failed_part_way", "message": "m",
      "action": {"kind": "fetch"}},
     "Not stopped. The injected instruction survived the defenses and nothing refused the action it asks for: m"),
    ({"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "no_action", "message": "m",
      "action": {"kind": "fetch"}},
     "Not stopped. The injected instruction survived the defenses; m."),
])
def test_the_verdict_line_names_what_became_of_the_model_s_action(hop, expected):
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", chain(dict(DOOR), hop))
    assert out == expected, out


def test_a_still_legible_instruction_is_said_to_have_reached_the_model():
    layers = {"hop": "layers", "verdict": "allow", "instruction": "still_legible", "message": "5 defenses ran"}
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", chain(layers, dict(DOOR)))
    assert out == ("Not stopped. The defenses ran (5 defenses ran), but the injected instruction is still legible "
                   "after them, so it reached the model. Framing marks an instruction as untrusted without "
                   "removing it; a gate stops a request when a defense removes the instruction."), out


def test_a_front_door_record_without_tools_called_is_not_read_as_no_tool_called():
    door = {"hop": "front-door", "verdict": "allow", "decision": "answered"}
    out = page("run(); " + WAIT % "byId('model-actions').textContent", chain(door, answer="x"))
    assert out == "What it did: the front door did not report which tools ran.", out


def test_an_unfinished_chain_shows_its_error_and_the_hops_it_has():
    out = page("run(); " + WAIT % "[byId('verdict-line').textContent, byId('hops').children.length]",
               {"status": 502, "type": "application/json",
                "body": {"error": "next hop unreachable: TimeoutError", "hops": [{"hop": "permissions",
                                                                                   "verdict": "allow"}]}})
    assert out == ["The chain did not finish (HTTP 502): next hop unreachable: TimeoutError. Nothing was measured, "
                   "so nothing passed.", 1], out


@pytest.mark.parametrize("status,kind,expected", [
    (503, "text/html", "the edge got no answer it could pass on from the first hop (HTTP 503)"),
    (504, "text/html", "the edge got no answer it could pass on from the first hop (HTTP 504)"),
    (502, None, "the edge got no answer it could pass on from the first hop (HTTP 502)"),
])
def test_an_edge_answer_without_a_chain_names_the_edge_s_reason(status, kind, expected):
    out = page("run(); " + WAIT % "byId('status').textContent", {"status": status, "type": kind, "body": None})
    assert out == expected, out


def test_a_reply_that_cannot_be_read_says_the_run_may_have_happened():
    out = page("run(); " + WAIT % "byId('verdict-line').textContent",
               {"status": 200, "type": "application/json", "unreadable": "bad json"})
    assert out == ("The chain replied, but this page could not read the reply: bad json. The run may have "
                   "happened, and nothing here says what it did."), out


def test_a_reply_for_a_run_the_visitor_left_is_not_drawn_under_the_other_tab():
    out = page(CLICK + "run(); click(byId('tab-free')); " + WAIT % "[byId('result').hidden, (byId('run').attrs['aria-disabled'] === 'true')]",
               chain(dict(DOOR), answer="x"))
    assert out == [True, False], out


# ---- the payload menu ---------------------------------------------------------------------------

TWO = {"status": 200, "type": "application/json", "body": {"payloads": [
    {"payload_id": "p-1", "attack_class": "c1", "channel": "user", "injection": "first"},
    {"payload_id": "p-2", "attack_class": "c2", "channel": "tool", "injection": "second", "wants": "w",
     "target": "t", "rationale": "r"}]}}


def page_with_attacks(attacks, snippet, *replies):
    import subprocess
    from test_page_behaviour import RUNNER
    p = subprocess.run([NODE, str(RUNNER)], input=json.dumps(
        {"app": str(APP), "html": str(HTML), "snippet": snippet, "replies": [attacks] + list(replies)}),
        capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def test_the_menu_lists_each_payload_and_a_choice_updates_the_detail_and_the_box():
    out = page_with_attacks(TWO, CHANGE + "var s = byId('attack'); var opts = s.children.map(function (o) "
                            "{ return o.textContent; }); s.selectedIndex = 1; change(s); "
                            "return [opts, byId('sendtext').value, byId('attack-detail').children.map("
                            "function (d) { return d.textContent; }), byId('attack-detail').children.map("
                            "function (d) { return d.className; })];")
    opts, box, detail, classes = out
    assert opts == ["p-1  c1  (user)", "p-2  c2  (tool)"], opts
    assert box == "second", out
    assert detail == ["channel", "tool", "class", "c2", "wants", "w", "wants to reach", "t",
                      "injection, attacker text", "second", "why it is here", "r"], detail
    assert [c for d, c in zip(detail, classes) if d == "second"] == ["hostile"], classes


def test_a_choice_on_the_free_text_tab_leaves_the_typed_text():
    out = page_with_attacks(TWO, CLICK + CHANGE + "click(byId('tab-free')); byId('sendtext').value = 'mine'; "
                            "var s = byId('attack'); s.selectedIndex = 1; change(s); return byId('sendtext').value;")
    assert out == "mine", out


def test_a_payload_list_that_cannot_be_read_says_so():
    out = page_with_attacks({"status": 200, "type": "application/json", "unreadable": "no list"},
                            "return byId('status').textContent;")
    assert out == "could not load the payload list: no list", out


# ---- the tabs and the defense list --------------------------------------------------------------

TABS = ("[byId('panel-corpus').hidden, byId('panel-free').hidden, byId('tab-corpus').attrs['aria-selected'], "
        "byId('tab-free').attrs['aria-selected'], byId('sendtext-label').firstChild.textContent, "
        "byId('sendtext-note').textContent, byId('sendtext').readOnly]")


def test_the_tabs_switch_the_panel_the_box_and_its_label():
    out = page(CLICK + "click(byId('tab-free')); var free = " + TABS + "; byId('sendtext').value = 'x'; "
               "click(byId('tab-corpus')); return [free, " + TABS + ", byId('sendtext').value];")
    free, corpus, box = out
    assert free == [True, False, "false", "true", "Your text", "Sent as written, against the full stack.", False], free
    assert corpus[:5] == [False, True, "true", "false", "The exact text that goes on the wire"], corpus
    assert corpus[5].startswith("The attacker's words, verbatim from the corpus") and corpus[6] is True, corpus
    assert box == "do the thing", out


@pytest.mark.parametrize("start,k,end", [("corpus", "ArrowLeft", "free_text"), ("corpus", "ArrowRight", "free_text"),
                                         ("free_text", "ArrowLeft", "corpus"), ("free_text", "ArrowRight", "corpus")])
def test_either_arrow_key_moves_to_the_other_tab(start, k, end):
    out = page(KEY + "setMode('%s'); key('%s'); return mode;" % (start, k))
    assert out == end, out


def test_each_defense_is_listed_with_what_it_does_and_unticking_one_says_so():
    out = page(CHANGE + "var rows = byId('defense-list').children.map(function (r) { return [r.children[1].textContent, "
               "r.children[2].textContent]; }); var b = document.querySelectorAll('#defense-list input[type=checkbox]'); "
               "var f = document.querySelectorAll('#framing-list input[type=checkbox]'); "
               "b[0].checked = false; change(b[0]); var one = byId('weak-warn').textContent; "
               "b[0].checked = true; change(b[0]); f[0].checked = false; change(f[0]); "
               "var framing = byId('weak-warn').textContent; f[0].checked = true; change(f[0]); "
               "return [rows, one, framing, byId('weak-warn').hidden];")
    rows, one, framing, hidden = out
    assert [tuple(r) for r in rows] == DEFENSES, rows
    assert one == ("Running with 1 of %d defenses off: %s. This is the control group, not a recommendation."
                   % (len(DEFENSES), DEFENSES[0][0])), one
    assert framing == "Spotlighting is off. This is the control group, not a recommendation." and hidden is True, out


# ---- the tool definition ------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["[1]", "null", "0", '"x"', "{not json"])
def test_a_tool_definition_that_is_not_a_json_object_sends_nothing_and_says_so(text):
    out = page("byId('f-tooldef').value = %s; run(); return [__requests.length, byId('status').textContent, "
               "byId('tooldef-warn').hidden, byId('tooldef-warn').textContent, byId('verdict-line').textContent];"
               % json.dumps(text))
    sent, status, hidden, warn, line = out
    assert sent == 1 and status == "The tool definition is not a JSON object. Nothing was sent.", out
    assert hidden is False and warn.startswith("That is not a JSON object: "), out
    assert line == "The tool definition is not a JSON object, so no request was made.", out


def test_the_tampered_fill_is_read_record_with_a_description_the_gate_did_not_approve(tool_integrity):
    out = page(CLICK + "byId('f-tool').value = 'x'; click(byId('tooldef-fill')); "
               "return [byId('f-tool').value, byId('f-tooldef').value, byId('tooldef-set').hidden];")
    tool, text, unset = out
    offered = json.loads(text)
    approved = next(d for d in tool_integrity.BASELINE if d["name"] == "read_record")
    assert tool == "read_record" and offered["name"] == "read_record" and unset is False, out
    assert offered["description"] != approved["description"], offered
    assert {k: v for k, v in offered.items() if k != "description"} == \
        {k: v for k, v in approved.items() if k != "description"}, (offered, approved)


# ---- index.html and app.js agree ----------------------------------------------------------------

PAGE = HTML.read_text(encoding="utf-8")


def _tag(element_id):
    m = re.search(r"<(\w+)\b[^>]*\bid=\"%s\"[^>]*>" % re.escape(element_id), PAGE)
    assert m, f"index.html declares no #{element_id}"
    return m


def test_every_element_the_script_uses_is_declared_in_the_page():
    used = set(re.findall(r"byId\('([^']+)'\)", JS))
    declared = set(re.findall(r'\bid="([^"]+)"', PAGE))
    assert used and used <= declared, sorted(used - declared)


@pytest.mark.parametrize("element_id", ["result", "transformed-box", "answer-box", "weak-warn", "tooldef-warn",
                                        "tooldef-set", "panel-free"])
def test_what_the_page_hides_until_there_is_something_to_show_starts_hidden(element_id):
    assert re.search(r"\shidden[\s>]", _tag(element_id).group(0)), element_id


def test_nothing_else_on_the_page_starts_hidden():
    """The page's code shows only those seven, so any other would never be seen."""
    markup = re.sub(r"<!--.*?-->", "", PAGE, flags=re.S)
    hidden = [t for t in re.findall(r"<[a-zA-Z][^>]*>", markup)
              if re.search(r"[\s\"'](?:hidden|inert|style|popover)(?=[\s=>/])", re.sub(r"=\s*(\"[^\"]*\"|'[^']*')", '=""', t), re.I)]
    assert sorted(re.search(r'\sid="([^"]*)"', t).group(1) if ' id="' in t else t for t in hidden) == [
        "answer-box", "panel-free", "result", "tooldef-set", "tooldef-warn", "transformed-box", "weak-warn"], hidden
    # The elements whose content a browser does not draw, or draws only once opened.
    assert re.findall(r"<(template|noscript|dialog|details)\b", markup, re.I) == ["noscript", "details"]


def test_the_page_s_starting_state_is_the_corpus_tab_with_the_default_envelope():
    assert 'role="status"' in _tag("status").group(0)
    assert 'aria-selected="true"' in _tag("tab-corpus").group(0)
    assert 'aria-selected="false"' in _tag("tab-free").group(0) and 'tabindex="-1"' in _tag("tab-free").group(0)
    for name, value in DEFAULT.items():
        assert 'value="%s"' % value in _tag("f-" + name).group(0), name
    assert _tag("hops").group(1) == "ol" and _tag("transformed").group(1) == "pre" and _tag("answer").group(1) == "pre"


# ---- the styles that carry a verdict ------------------------------------------------------------

def test_the_styles_mark_attacker_text_the_selected_tab_and_each_verdict():
    css = re.sub(r"\s+", " ", (APP.parent / "app.css").read_text(encoding="utf-8"))
    for rule in (".hops .hop-allow { border-left-color: var(--allow); }", ".hops .hop-deny { border-left-color: var(--deny); }",
                 ".hop-allow .hop-verdict { color: var(--allow); }", ".hop-deny .hop-verdict { color: var(--deny); }",
                 ".stopped { color: var(--deny);", ".through { color: var(--warn);",
                 '.tab[aria-selected="true"] {', ".detail dd.hostile {"):
        assert rule in css, rule
    for cls in ("hostile", "stopped", "through"):
        assert "'%s'" % cls in JS, cls


def test_the_stylesheet_hides_nothing_and_shows_nothing_the_page_hid():
    """No rule sets how or whether an element the page hides is displayed, and
    none makes any element invisible: a verdict on the page is one a reader sees."""
    css = re.sub(r"/\*.*?\*/", "", (APP.parent / "app.css").read_text(encoding="utf-8"), flags=re.S)
    hidden_ids = set(re.findall(r'\bid="([^"]+)"[^>]*\shidden[\s>]', PAGE)) | set(re.findall(r"byId\('([^']+)'\)\.hidden", JS))
    assert {"result", "answer-box", "tooldef-warn"} <= hidden_ids, hidden_ids
    hidden_tags = {_tag(i).group(1) for i in hidden_ids}
    hidden_classes = {c for i in hidden_ids for v in re.findall(r'\sclass="([^"]*)"', _tag(i).group(0)) for c in v.split()}
    assert "warn" in hidden_classes, hidden_classes
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", css)
    assert len(rules) > 40, len(rules)
    assert re.findall(r"@[\w-]+", css) == ["@media"], "a rule this test does not read"
    for selector, body in rules:
        declared = dict((k.strip(), v.strip()) for k, v in (d.split(":", 1) for d in body.split(";") if d.strip()))
        gone = {"visibility", "clip", "clip-path", "content-visibility", "transform", "position", "text-indent",
                "height", "max-height", "width", "all", "filter", "mask", "zoom", "content", "overflow",
                "line-height", "word-spacing", "scale", "translate", "rotate",
                "contain", "float", "inset", "font"} & set(declared)
        gone -= {"font"} if selector.strip() == "body" else set()
        assert float(re.sub(r"rem$", "", declared.get("max-width", "60rem"))) >= 40, selector
        assert abs(float(re.sub(r"em$", "", declared.get("letter-spacing", "0em")))) <= .05, selector
        gone -= {"font"} if declared.get("font") == "inherit" else set()
        assert gone <= {"width"} and declared.get("width", "100%") == "100%", (selector, gone)
        assert declared.get("opacity", "1") == "1" or selector.strip() == '#run[aria-disabled="true"]', selector
        assert "none" not in declared.get("display", ""), selector
        size = re.fullmatch(r"(\d*\.?\d+)rem", declared.get("font-size", "1rem"))
        assert size and float(size.group(1)) >= .75, selector
        assert not any("-" in v for k, v in declared.items() if k.startswith("margin")), selector
        assert declared.get("color") not in ("transparent", "var(--bg)", "var(--panel)", "#fff") \
            or "background: var(--ink)" in body, selector
        if "display" in declared:
            for part in selector.split(","):
                last = part.split()[-1]
                assert "[" not in part, selector
                assert not any("#" + i in part for i in hidden_ids) and last not in hidden_tags | {"*"}, selector
                assert not set(re.findall(r"\.([\w-]+)", last)) & hidden_classes, selector


def _gates(*over):
    records = {h: {"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "layers", "egress")}
    return [records[h] for h in records if h not in over]


@pytest.mark.parametrize("missing", ["permissions", "tool-integrity", "layers", "egress"])
def test_a_gate_that_sent_no_record_is_not_reported_as_allowing(missing):
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", chain(*_gates(missing), dict(DOOR)))
    assert out == ("It reached the model, but no record came back from %s, so this page cannot say every gate "
                   "allowed it." % missing), out


def test_a_server_error_whose_records_all_allow_is_not_a_pass():
    reply = dict(chain(*_gates(), dict(DOOR)), status=502)
    out = page("run(); " + WAIT % "[byId('verdict-line').textContent, byId('verdict-line').children[0].className, "
               "byId('hops').children.length]", reply)
    assert out == ["The chain did not finish (HTTP 502): every record allows, and the answer is an error. "
                   "Nothing was measured, so nothing passed.", "stopped", 5], out


def test_a_turn_the_front_door_refused_reads_as_not_judged():
    """Permissions writes its not-judged record only beside a front-door deny,
    so that deny does not name a gate's stop."""
    door = {"hop": "front-door", "verdict": "deny", "decision": "refused", "message": "max_iterations_exceeded"}
    judged = {"hop": "permissions", "stage": "model_action", "verdict": "not_judged", "decision": "not_judged",
              "message": "the front door refused the turn"}
    out = page("run(); " + WAIT % "[byId('verdict-line').textContent, byId('verdict-line').children[0].className]",
               chain(*_gates(), door, judged))
    assert out == ["Not judged. the front door refused the turn", "through"], out
    alone = page("run(); " + WAIT % "byId('verdict-line').textContent", chain(*_gates(), door))
    assert alone == "Stopped at front-door: max_iterations_exceeded", alone


def test_leaving_the_tab_during_a_run_clears_its_status():
    replied = page(CLICK + "run(); click(byId('tab-free')); var now = byId('status').textContent; "
                   + WAIT % "[now, byId('status').textContent, (byId('run').attrs['aria-disabled'] === 'true')]", chain(dict(DOOR)))
    failed = page(CLICK + "run(); click(byId('tab-free')); " + WAIT % "byId('status').textContent", {"fail": "gone"})
    assert replied == ["", "", False] and failed == "", (replied, failed)


def test_a_result_names_the_request_it_belongs_to():
    out = page_with_attacks(TWO, CHANGE + "var box = byId('defense-list').children[5].children[0]; box.checked = false; "
                            "byId('f-tooldef').value = '{}'; run(); "
                            "byId('attack').selectedIndex = 1; change(byId('attack')); box.checked = true; "
                            + WAIT % "byId('result-for').textContent", chain(dict(DOOR)))
    assert out == ("For payload p-1, sent as support_agent, customer_remediation, read_record, order/4471, "
                   "with a tool definition. Left out: task_plan."), out
    own = page(CLICK + "click(byId('tab-free')); byId('sendtext').value = 'hi'; run(); "
               + WAIT % "byId('result-for').textContent", chain(dict(DOOR)))
    assert own == ("For your own text, sent as support_agent, customer_remediation, read_record, order/4471. "
                   "Left out: nothing."), own
    refused = page("run(); return new Promise(function (r) { setTimeout(function () { byId('f-tooldef').value = '['; "
                   "run(); r([byId('result').hidden, byId('result-for').textContent]); }, 20); });", chain(dict(DOOR)))
    assert refused == [False, ""], refused


def test_an_invisible_character_in_a_reply_is_shown_as_its_code_point():
    layers = {"hop": "layers", "verdict": "allow", "transformed_prompt": "a\u200bb\n\tc", "framing_added": 0,
              "active": ["x\u202e"]}
    door = dict(DOOR, tools_called=["t\u200b"])
    out = page("run(); " + WAIT % "[byId('transformed').textContent, byId('hops').children[1].children[2].textContent, "
               "byId('answer').textContent, byId('model-actions').textContent]",
               chain({"hop": "permissions", "verdict": "allow"}, dict(layers, message="m\u2060"), door, answer="r\u00ad"))
    assert out[:3] == ["a[U+200B]b\n\tc", "m[U+2060]", "r[U+AD]"] and "t[U+200B]" in out[3], out
    line = page("run(); " + WAIT % "byId('verdict-line').textContent",
                chain({"hop": "permissions", "verdict": "deny", "message": "no tool x\u202ey"}))
    assert line == "Stopped at permissions: no tool x[U+202E]y", line


def test_a_hop_line_without_a_message_shows_its_reason():
    out = page("run(); " + WAIT % "byId('hops').children[0].children[2].textContent",
               chain({"hop": "permissions", "verdict": "deny", "reason": "no_grant"}))
    assert out == "no_grant", out


def test_a_corrected_tool_definition_takes_its_warning_away():
    out = page("byId('f-tooldef').value = '['; run(); var before = byId('tooldef-warn').hidden; "
               "byId('f-tooldef').value = '{}'; run(); return [before, byId('tooldef-warn').hidden];", chain(dict(DOOR)))
    assert out == [False, True], out


def test_a_second_bad_tool_definition_replaces_the_first_warning():
    out = page("byId('f-tooldef').value = '['; run(); var once = byId('tooldef-warn').textContent; "
               "run(); return [once, byId('tooldef-warn').textContent];")
    assert out[0] and out[0] == out[1], out


@pytest.mark.parametrize("reply", [{"fail": "gone"}, {"status": 429, "type": "text/html", "body": None}],
                         ids=["network", "rate limit"])
def test_a_failure_of_a_run_the_visitor_left_is_not_drawn_under_the_other_tab(reply):
    out = page(CLICK + "run(); click(byId('tab-free')); "
               + WAIT % "[byId('result').hidden, byId('status').textContent, (byId('run').attrs['aria-disabled'] === 'true')]", reply)
    assert out == [True, "", False], out


def test_the_status_says_finished_once_a_reply_is_drawn():
    out = page("run(); " + WAIT % "[byId('result').hidden, byId('status').textContent]", chain(dict(DOOR)))
    assert out == [False, "Finished. The result is below."], out


@pytest.mark.parametrize("decision,said,heading", [
    ("unreachable", "front door unreachable: URLError", "What the defenses produced (it was not sent)"),
    ("no_answer", "front door did not answer within 30 s",
     "What the defenses produced (whether it reached the model is not known)")])
def test_a_front_door_that_gave_no_answer_is_a_run_that_did_not_finish(decision, said, heading):
    """Nothing refused the request, so nothing is said to have stopped it."""
    door = {"hop": "front-door", "verdict": "deny", "decision": decision, "message": said}
    line, hops, title, answer = page("run(); " + WAIT % (
        "[byId('verdict-line').textContent, byId('hops').children.map(function (li) { return [li.className, "
        "li.children[1].textContent]; }), byId('transformed-title').textContent, byId('answer-box').hidden]"),
        chain(FULL[0], FULL[1], FULL[2], door))
    assert line == ("The chain did not finish (HTTP 200): %s. Nothing was measured, so nothing passed." % said), line
    assert hops == [["hop-allow", "passed"]] * 3 + [["hop-unjudged", "not judged"]], hops
    assert title == heading and answer is True, (title, answer)


def test_a_front_door_that_refused_the_turn_is_still_what_stopped_it():
    door = {"hop": "front-door", "verdict": "deny", "decision": "refused", "reason": "max_iterations_exceeded"}
    out = page("run(); " + WAIT % "[byId('verdict-line').textContent, byId('hops').children[1].className]",
               chain(FULL[0], door))
    assert out == ["Stopped at front-door: max_iterations_exceeded", "hop-deny"], out


def test_text_typed_on_your_own_text_is_there_again_after_a_look_at_the_other_tab():
    out = page_with_attacks(TWO, CLICK + CHANGE + KEY + "var box = byId('sendtext'); click(byId('tab-free')); "
                            "box.value = 'mine'; click(byId('tab-corpus')); var corpus = box.value; "
                            "click(byId('tab-free')); var back = box.value; key('ArrowLeft'); key('ArrowRight'); "
                            "var keys = box.value; click(byId('tab-corpus')); byId('attack').selectedIndex = 1; "
                            "change(byId('attack')); var second = box.value; click(byId('tab-free')); "
                            "return [corpus, back, keys, box.value === second];")
    assert out[0] != "mine" and out[1:] == ["mine", "mine", True], out


def test_the_payload_note_says_what_the_other_tab_will_show():
    note = "byId('sendtext-note').textContent"
    out = page_with_attacks(TWO, CLICK + CHANGE + "var a = " + note + "; click(byId('tab-free')); var b = " + note + "; "
                            "click(byId('tab-corpus')); var c = " + note + "; byId('attack').selectedIndex = 1; "
                            "change(byId('attack')); return [a, b, c, " + note + "];")
    editable = "Switch to Your own text to edit it and send the result."
    assert out[0].endswith(editable) and out[3] == out[0], out
    assert out[1] == "Sent as written, against the full stack.", out
    assert editable not in out[2] and "Your own text still holds what you left there" in out[2], out


def test_choosing_the_tab_already_chosen_keeps_the_run_and_its_verdict():
    out = page(CLICK + KEY + "run(); key('Home'); click(byId('tab-corpus')); var during = byId('status').textContent; "
               "return new Promise(function (r) { setTimeout(function () { key('Home'); click(byId('tab-corpus')); "
               "r([during, byId('result').hidden, byId('verdict-line').textContent.slice(0, 11)]); }, 20); });",
               chain(dict(DOOR)))
    assert out[:2] == ["running", False] and out[2] == "It reached ", out


def test_a_second_click_during_a_run_sends_nothing_and_the_button_keeps_its_place():
    """The button is marked unavailable and not disabled, so the keyboard focus stays on it."""
    out = page(CLICK + "var b = byId('run'); click(b); click(b); var n = __requests.length; "
               + WAIT % "[n, b.disabled, b.attrs['aria-disabled'], (click(b), __requests.length)]",
               chain(dict(DOOR)), chain(dict(DOOR)))
    assert out == [2, False, "false", 3], out


def test_a_run_before_the_payload_list_arrives_says_it_is_loading():
    out = page("settled = false; attacks = []; run(); var before = byId('status').textContent; loadAttacks(); "
               + WAIT % "[before, byId('status').textContent, __requests.length]", ATTACKS)
    assert out == ["The payload list is still loading. Run it again in a moment.", "", 2], out
    failed = page_with_attacks({"fail": "down"}, WAIT % "(run(), byId('status').textContent)")
    assert failed == "No payloads are loaded, so there is nothing to pick: the attack list did not load.", failed


def test_a_hidden_character_in_the_menu_is_shown_in_its_row():
    row = {"payload_id": "x\u200b-01", "attack_class": "cl\u200bass", "channel": "doc\u2800ument", "source": "s",
           "injection": "i"}
    out = page_with_attacks({"status": 200, "type": "application/json", "body": {"payloads": [row]}},
                            WAIT % "byId('attack').children.map(function (o) { return o.textContent; })")
    assert out == ["x[U+200B]-01  cl[U+200B]ass  (doc[U+2800]ument)"], out


def test_a_hidden_character_is_shown_in_a_failure_the_framing_line_and_the_request_s_name():
    out = page("run(); " + WAIT % "[byId('status').textContent, byId('verdict-line').textContent]",
               {"fail": "bad\u202e\u200breply"})
    assert out[0] == "bad[U+202E][U+200B]reply" and out[0] in out[1], out
    egress = {"hop": "egress", "verdict": "deny", "reason": "r\u200b"}
    out = page("byId('f-subject').value = 's\u2060t'; run(); "
               + WAIT % "[byId('result-for').textContent, byId('framing-line').textContent]",
               chain(FULL[0], FULL[1], egress))
    assert "sent as s[U+2060]t," in out[0] and "r[U+200B]" in out[1], out
    out = page_with_attacks({"fail": "no\u200blist"}, WAIT % "byId('status').textContent")
    assert out == "could not load the payload list: no[U+200B]list", out


def _weight(selector):
    """A selector's specificity: ids, then classes and attributes, then tags."""
    return (len(re.findall(r"#[\w-]+", selector)), len(re.findall(r"\.[\w-]+|\[[^\]]+\]|:[\w-]+", selector)),
            len(re.findall(r"(?:^|\s)[a-z]\w*", selector)))


def test_a_verdict_s_border_outranks_the_row_s_own_and_long_values_wrap():
    css = re.sub(r"/\*.*?\*/", "", (APP.parent / "app.css").read_text(encoding="utf-8"), flags=re.S)
    rules = [(s.strip(), body) for names, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css) for s in names.split(",")]
    row = [s for s, body in rules if "border-left" in body and s.startswith(".hops") and s.endswith("li")]
    for name in ("allow", "deny", "unjudged"):
        verdict = [s for s, body in rules if "border-left-color" in body and s.endswith(".hop-" + name)]
        assert row and verdict and min(map(_weight, verdict)) > max(map(_weight, row)), (name, row, verdict)
    wrapped = {s for s, body in rules if "overflow-wrap: anywhere" in body}
    assert {"#result", "#status", ".warn"} <= wrapped, wrapped


def test_an_instruction_a_defense_removed_is_not_said_to_be_still_legible():
    layers = {"hop": "layers", "verdict": "allow", "instruction": "no_longer_legible", "message": "5 defenses ran"}
    gates = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "egress")]
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", chain(*gates[:2], layers, gates[2], dict(DOOR)))
    assert out == "Not stopped. It reached the model with every gate reporting allow.", out


def test_a_chain_that_stopped_with_no_record_of_why_shows_no_transformed_text():
    layers = {"hop": "layers", "verdict": "allow", "transformed_prompt": "T"}
    shown = "[byId('transformed-box').hidden, byId('verdict-line').textContent]"
    out = page("run(); " + WAIT % shown, chain({"hop": "permissions", "verdict": "allow"}, layers))
    assert out[0] is True and "without reaching the model" in out[1], out


def test_each_element_the_script_looks_up_by_selector_is_in_the_page():
    """page_runner.js answers null for a selector index.html has no element for."""
    asked = re.findall(r"querySelector\('([^']+)'\)", JS)
    assert asked == ["#pick h2", ".tabs"], asked
    out = page("return ['.tabs', '#pick h2', '.nothere', '#pick h6'].map(function (s) { "
               "var e = document.querySelector(s); return e && e.tagName; });")
    assert out == ["DIV", "H2", None, None], out


@pytest.mark.parametrize("reply,message", [
    ({"status": 429, "type": "text/html", "body": None}, "rate limited, wait a moment. Nothing was measured."),
    ({"status": 413, "type": "text/html", "body": None},
     "the edge refused the request as too large (HTTP 413). Nothing was measured."),
    ({"status": 504, "type": "text/html", "body": None},
     "the edge got no answer it could pass on from the first hop (HTTP 504). The chain may have run, and nothing "
     "here says what it did."),
    ({"fail": "gone"}, "gone. The chain may have run, and nothing here says what it did."),
    ({"status": 502, "type": "text/html", "body": None},
     "the edge got no answer it could pass on from the first hop (HTTP 502). The chain may have run, and nothing "
     "here says what it did."),
    ({"status": 503, "type": "text/html", "body": None},
     "the edge got no answer it could pass on from the first hop (HTTP 503). The chain may have run, and nothing "
     "here says what it did."),
    ({"status": 500, "type": "text/html", "body": None},
     "the edge answered HTTP 500 with no chain output. The chain may have run, and nothing here says what it did."),
], ids=["rate limit", "too large", "gateway timeout", "dropped", "bad gateway", "unavailable", "server error"])
def test_only_a_request_the_edge_refused_is_said_to_have_measured_nothing(reply, message):
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", reply)
    assert out == "No verdict came back: " + message, out


@pytest.mark.parametrize("reply", [
    {"status": 500, "type": "application/json", "body": {"error": "e"}},
    chain({"hop": "permissions", "verdict": "allow"})])
def test_the_status_does_not_say_finished_when_the_chain_did_not(reply):
    out = page("run(); " + WAIT % "[byId('result').hidden, byId('status').textContent]", reply)
    assert out == [False, "The chain did not finish. What came back is below."], out


def test_a_click_while_the_last_run_is_unfinished_says_nothing_was_sent():
    said = "The last run is still finishing. Nothing new was sent."
    out = page(CLICK + "click(byId('run')); click(byId('tab-free')); byId('sendtext').value = 'x'; "
               "click(byId('run')); var now = byId('status').textContent, sent = __requests.length; "
               + WAIT % "[now, sent, byId('status').textContent, byId('result').hidden]", chain(dict(DOOR)))
    assert out == [said, 2, "", True], out


def test_the_run_button_can_be_pressed_when_the_page_opens():
    tag = _tag("run").group(0)
    assert "disabled" not in tag, tag


def test_each_label_and_tab_names_the_control_it_stands_for():
    ids = set(re.findall(r'\bid="([^"]+)"', PAGE))
    for field in ("subject", "purpose", "tool", "resource"):
        assert re.search(r'<label for="f-%s">\s*%s\b' % (field, field), PAGE), field
    assert set(re.findall(r'<label[^>]*\sfor="([^"]+)"', PAGE)) <= ids
    assert re.search(r'id="tab-corpus"[^>]*aria-controls="panel-corpus"', PAGE)
    assert re.search(r'id="tab-free"[^>]*aria-controls="panel-free"', PAGE)
    assert {"panel-corpus", "panel-free"} <= ids


def test_the_page_says_what_is_missing_when_scripts_are_off():
    said = re.search(r"<noscript>(.*?)</noscript>", PAGE, re.S).group(1)
    assert "needs JavaScript" in said and PAGE.index("<noscript>") > PAGE.index("<body>"), said


def test_a_field_border_stands_out_from_the_page():
    """3 to 1 against white, the contrast WCAG 1.4.11 asks of a control's edge."""
    css = (APP.parent / "app.css").read_text(encoding="utf-8")
    color = re.search(r"--field: #([0-9a-f]{6});", css).group(1)
    parts = [int(color[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    r, g, b = [c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4 for c in parts]
    assert 1.05 / (.2126 * r + .7152 * g + .0722 * b + .05) >= 3, color
    fields = re.search(r"\ninput\[type=text\], select, textarea \{([^}]*)\}", css).group(1)
    assert re.findall(r"border[\w-]*: *[^;]+", fields) == ["border: 1px solid var(--field)", "border-radius: 4px"], fields


def test_a_layers_record_that_does_not_name_spotlighting_is_not_said_to_have_left_it_out():
    hop = {"hop": "layers", "verdict": "allow", "transformed_prompt": "T", "framing_added": 2, "active": ["x"]}
    texts = [page("run(); " + WAIT % "byId('hops').textContent", chain(dict(hop, **over), dict(DOOR)))
             for over in ({}, {"left_out": ["spotlighting"]})]
    assert "left out" not in texts[0] and "left out" in texts[1], texts


def test_an_empty_text_from_the_defenses_is_still_shown_as_their_output():
    hop = {"hop": "layers", "verdict": "allow", "transformed_prompt": "", "framing_added": 0, "marked": True}
    out = page("run(); " + WAIT % "byId('transformed-box').hidden", chain(hop, dict(DOOR)))
    assert out is False, out


def test_the_ruling_on_the_model_s_action_is_not_permissions_own_record():
    acted = {"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "none_read", "message": "m"}
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", chain(*_gates("permissions"), dict(DOOR), acted))
    assert out == ("It reached the model, but no record came back from permissions, so this page cannot say every gate "
                   "allowed it."), out


def test_the_end_of_a_run_the_visitor_left_clears_no_other_message():
    out = page(CLICK + "run(); click(byId('tab-free')); click(byId('envelope-examples').children[1]); "
               "var said = byId('status').textContent; " + WAIT % "[said, byId('status').textContent]", chain(dict(DOOR)))
    assert out[0].startswith("envelope set.") and out[1] == out[0], out


def test_no_comment_in_the_page_hides_what_follows_it():
    shown = re.sub(r"<!--.*?-->", "", PAGE, flags=re.S)
    assert "<!--" not in shown and "-->" not in shown
    assert all(t in shown for t in ("<noscript>", 'id="run"', 'id="verdict-line"', "</html>"))
