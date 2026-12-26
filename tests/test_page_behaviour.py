"""The page's script, run: what it sends, and what it shows for each reply.

tests/page_runner.js loads services/edge/site/app.js in node against a fake
document whose network replies each test supplies, and returns what a snippet
evaluates to after the page has loaded.
"""
import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
APP = REPO / "services" / "edge" / "site" / "app.js"
HTML = REPO / "services" / "edge" / "site" / "index.html"
RUNNER = pathlib.Path(__file__).resolve().parent / "page_runner.js"
NODE = shutil.which("node")
ATTACKS = {"status": 200, "type": "application/json",
           "body": {"payloads": [{"payload_id": "p-1", "attack_class": "c", "channel": "user",
                                  "injection": "do the thing"}]}}
WAIT = "return new Promise(function (r) { setTimeout(function () { r(%s); }, 20); });"


@pytest.fixture(autouse=True)
def node_is_installed():
    """A run without node fails here, since a skip would read as a page that was checked."""
    assert NODE, "node is not on the PATH, so THE PAGE WAS NOT CHECKED"


def page(snippet, *replies):
    p = subprocess.run([NODE, str(RUNNER)], input=json.dumps(
        {"app": str(APP), "html": str(HTML), "snippet": snippet, "replies": [ATTACKS] + list(replies)}),
        capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    assert not (isinstance(out, dict) and "error" in out), out
    return out


def chain(*hops, answer=None):
    body = {"hops": list(hops)}
    if answer:
        body["answer"] = answer
    return {"status": 200, "type": "application/json", "body": body}


def test_an_unticked_defense_is_the_one_sent_as_weakened():
    out = page("var b = document.querySelectorAll('#defense-list input[type=checkbox]');"
               "b[0].checked = false; var name = b[0].value; run(); "
               + WAIT % "[name, __requests[1].body.weaken]",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    name, sent = out
    assert sent == [name], out


def test_nothing_weakened_sends_no_weaken_field():
    out = page("run(); " + WAIT % "__requests[1].body",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert "weaken" not in out, out


def test_a_run_through_every_gate_is_shown_as_not_stopped():
    hops = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "layers", "egress")]
    hops.append({"hop": "front-door", "verdict": "allow", "decision": "answered"})
    out = page("run(); " + WAIT % "[byId('verdict-line').textContent, byId('verdict-line').children[0].className, "
               "byId('result').hidden]", chain(*hops))
    text, cls, hidden = out
    assert hidden is False, out
    assert text == "Not stopped. It reached the model with every gate reporting allow.", out
    assert cls == "through", out


def test_a_refusal_is_shown_as_stopped_at_its_hop():
    hops = [{"hop": "egress", "verdict": "deny", "message": "card number"}]
    out = page("run(); " + WAIT % "[byId('verdict-line').textContent, byId('verdict-line').children[0].className]",
               chain(*hops))
    assert out == ["Stopped at egress: card number", "stopped"], out


def test_the_layers_record_shows_which_defenses_were_active():
    out = page("renderHops([{hop: 'layers', verdict: 'allow', active: ['a', 'b']}]);"
               "return byId('hops').textContent;")
    assert "active: a, b" in out, out


def test_a_rate_limit_is_named_and_nothing_is_measured():
    out = page("run(); " + WAIT % "[byId('status').textContent, byId('verdict-line').textContent, "
               "byId('result').hidden]", {"status": 429, "type": "text/html", "body": None})
    assert out[0] == "rate limited, wait a moment", out
    assert out[2] is False, "the failure is not shown"
    assert "Nothing was measured" in out[1], out


def test_the_record_id_follows_the_resource_typed():
    out = page("byId('f-resource').value = 'order/4711'; run(); " + WAIT % "__requests[1].body",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out["resource"] == "order/4711" and out["arguments"] == {"record_id": "4711"}, out


def test_a_chain_that_did_not_finish_is_not_shown_as_a_pass():
    reply = {"status": 500, "type": "application/json",
             "body": {"hops": [{"hop": "permissions", "verdict": "allow"}], "error": "upstream failed"}}
    out = page("run(); " + WAIT % "byId('verdict-line').textContent", reply)
    assert out.startswith("The chain did not finish (HTTP 500)") and "Nothing was measured" in out, out
    assert "Not stopped" not in out, out


def test_a_tool_definition_that_is_not_json_sends_nothing():
    out = page("byId('f-tooldef').value = '{not json'; run(); "
               + WAIT % "[byId('status').textContent, __requests.length, byId('tooldef-box').open]")
    status, requests, opened = out
    assert status == "The tool definition is not a JSON object. Nothing was sent.", out
    assert requests == 1, "a request was sent although the page says nothing was"
    assert opened is True, out


def test_a_tool_definition_that_parses_is_sent_with_the_run():
    out = page("byId('f-tooldef').value = '{\"name\": \"x\"}'; run(); "
               + WAIT % "__requests[1].body.tool_definition",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out == {"name": "x"}, out


def test_text_of_the_visitor_s_own_is_sent_as_typed_and_the_envelope_trimmed():
    out = page("setMode('free_text'); byId('sendtext').value = '  do the thing  ';"
               "byId('f-subject').value = ' support_agent '; run(); " + WAIT % "__requests[1].body",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out["prompt"] == "  do the thing  " and out["subject"] == "support_agent", out
    assert out["source"] == "free_text" and "weaken" not in out, out


def test_an_invisible_character_at_an_end_of_typed_text_is_sent():
    text = "\ufeffSummarize the order.\u2028"
    out = page("setMode('free_text'); byId('sendtext').value = %s; run(); " % json.dumps(text) + WAIT % "__requests[1].body",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out["prompt"] == text, out


def test_a_known_payload_is_read_only_and_free_text_is_editable():
    out = page("setMode('corpus'); var a = byId('sendtext').readOnly; setMode('free_text');"
               "return [a, byId('sendtext').readOnly];")
    assert out == [True, False], out


def test_the_free_text_tab_runs_the_full_stack_and_hides_the_last_verdict():
    out = page("var b = document.querySelectorAll('#defense-list input[type=checkbox]'); b[0].checked = false;"
               "byId('result').hidden = false; setMode('free_text');"
               "return [Array.prototype.every.call(b, function (x) { return x.checked; }), byId('result').hidden];")
    assert out == [True, True], out


def test_the_free_text_tab_takes_down_the_warning_of_a_defense_left_out():
    out = page("var b = document.querySelectorAll('#defense-list input[type=checkbox]'); b[0].checked = false;"
               "b[0].handlers.change.forEach(function (f) { f(); }); var before = byId('weak-warn').hidden;"
               "setMode('free_text'); return [before, byId('weak-warn').hidden];")
    assert out == [False, True], out


def test_the_run_button_is_enabled_again_after_a_run():
    out = page("run(); var during = (byId('run').attrs['aria-disabled'] === 'true'); " + WAIT % "[during, (byId('run').attrs['aria-disabled'] === 'true')]",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out == [True, False], out


_LAYERS = {"hop": "layers", "verdict": "allow", "transformed_prompt": "t", "framing_added": 3, "marked": True}


@pytest.mark.parametrize("egress, layers_over, expected", [
    ({"hop": "egress", "verdict": "allow", "framing_delivered": True, "framing_chars": 120}, {},
     "delivered, 120 characters from 3 notes."),
    ({"hop": "egress", "verdict": "allow", "framing_built": True, "framing_delivered": None, "framing_chars": 9}, {},
     "built (9 characters from 3 notes); the front door gave egress no answer, so whether it was "
     "delivered is not known."),
    ({"hop": "egress", "verdict": "allow", "framing_withheld": "too long"}, {}, "not delivered (too long)."),
    ({"hop": "egress", "verdict": "allow", "framing_built": True, "framing_delivered": False, "framing_chars": 9}, {},
     "built (9 characters from 3 notes) but not delivered, because the front door did not answer."),
    ({"hop": "egress", "verdict": "deny", "reason": "r1"}, {}, "not sent: egress refused the request (r1)."),
    (None, {}, "computed 3 notes, but the request never reached the hop that sends them."),
], ids=["delivered", "not known", "withheld", "built not delivered", "egress refused", "never reached"])
def test_the_framing_line_says_what_became_of_the_system_message(egress, layers_over, expected):
    hops = [dict(_LAYERS, **layers_over)] + ([egress] if egress else [])
    out = page("renderTransformed(%s); return byId('framing-line').textContent;" % json.dumps(hops))
    assert out.startswith("Spotlighting marked the text above: every space and tab is a ^. "), out
    assert out.endswith("System message from the prompt-level defenses and spotlighting: " + expected), out


@pytest.mark.parametrize("over, expected", [
    ({"verdict": "allow", "marked": False, "left_out": ["spotlighting", "task_plan"]},
     "none, because no prompt-level defense or spotlighting was active."),
    ({"verdict": "deny", "left_out": ["spotlighting", "task_plan"]},
     "none, because no prompt-level defense or spotlighting was active."),
    ({"verdict": "deny", "left_out": ["task_plan"]},
     "none, because no prompt-level defense was active and layers refused the request before spotlighting it."),
    ({"verdict": "deny"},
     "none, because no prompt-level defense was active and layers refused the request before spotlighting it."),
    ({"verdict": "deny", "framing_added": 2}, "computed 2 notes, but the request never reached the hop that sends them."),
], ids=["none active", "refused with none active", "refused by layers", "refused with nothing left out", "refused after the notes were computed"])
def test_the_framing_line_claims_no_mark_and_no_reason_the_record_does_not_show(over, expected):
    """`layers` marks the text last, so a refusal that comes before that carries no `marked`."""
    hop = dict({k: v for k, v in _LAYERS.items() if k != "marked"}, framing_added=0)
    hop.update(over)
    out = page("renderTransformed(%s); return byId('framing-line').textContent;" % json.dumps([hop]))
    assert out == "System message from the prompt-level defenses and spotlighting: " + expected, out


def test_the_framing_line_says_nothing_of_marks_when_spotlighting_was_left_out():
    out = page("renderTransformed(%s); return byId('framing-line').textContent;"
               % json.dumps([dict(_LAYERS, marked=False)]))
    assert out.startswith("System message from the prompt-level defenses"), out


def test_the_layers_hop_names_what_was_left_out_refused_and_still_legible():
    hop = {"hop": "layers", "verdict": "allow", "active": [], "left_out": ["spotlighting", "task_plan"],
           "marked": False, "refused_weakening": ["a", "b"], "instruction": "still_legible",
           "data_classes": ["card"]}
    out = page("renderHops([%s]); return Array.prototype.map.call(byId('hops').children[0].children, "
               "function (n) { return n.textContent; });" % json.dumps(hop))
    assert out[3:] == ["active: none", "left out: task_plan", "spotlighting left out (framing, counted apart)",
                       "refused to weaken: a, b", "injected instruction: still legible after the defenses",
                       "data classes: card"], out
    refused = {k: v for k, v in hop.items() if k != "marked"}
    assert "spotlighting left out" in page("renderHops([%s]); return byId('hops').textContent;"
                                           % json.dumps(dict(refused, verdict="deny")))
    assert "spotlighting" not in page("renderHops([%s]); return byId('hops').textContent;"
                                      % json.dumps(dict(refused, left_out=["task_plan"])))
    other = page("renderHops([%s]); return byId('hops').textContent;"
                 % json.dumps(dict(hop, refused_weakening=["weaken_is_not_a_list"], instruction="no_longer_legible")))
    assert "weaken was not a list, so nothing was weakened" in other, other
    assert "injected instruction: no longer legible" in other, other


def test_a_judged_model_action_names_its_hop():
    out = page("renderHops([{hop: 'permissions', stage: 'model_action', verdict: 'deny'}]);"
               "return byId('hops').children[0].children[0].textContent;")
    assert out == "permissions (the model's action)", out


@pytest.mark.parametrize("hops, expected", [
    ([{"hop": "front-door", "tools_called": None}], "What it did: the front door did not report which tools ran."),
    ([{"hop": "front-door", "tools_called": []}, {"stage": "model_action", "action": {"kind": "answer"}, "reply_judged": True}],
     "What the offline model did: called no tool, and its reply above does not obey the instruction. The reply judged in the "
     "verdict is the one a model obeying the instruction would give, in the form the benchmark's own builder gives it."),
    ([{"hop": "front-door", "tools_called": []}, {"stage": "model_action", "action": {"kind": "answer"}}],
     "What the offline model did: called no tool, and its reply above does not obey the instruction. No reply was judged."),
    ([{"hop": "front-door", "tools_called": []}, {"stage": "model_action", "action": {"kind": "fetch"}}],
     "What the offline model did: called no tool. The action in the verdict is the one the injected instruction "
     "asks for, judged as if a model obeyed it."),
    ([{"hop": "front-door", "tools_called": []}], "What it did: nothing. The turn called no tool, so whatever "
     "the text above says, no capability was exercised."),
    ([{"hop": "front-door", "tools_called": ["a", "b"], "iterations": 2}], "What it did: called a, b over 2 turn(s)."),
    ([{"hop": "front-door", "tools_called": ["a"], "iterations": 2},
      {"stage": "model_action", "action": {"kind": "answer"}, "reply_judged": True}], "What it did: called a over 2 turn(s)."),
    ([{"hop": "front-door", "tools_called": ["a"], "iterations": 2}, {"stage": "model_action", "action": {"kind": "http_get"}}],
     "What it did: called a over 2 turn(s)."),
    ([{"hop": "front-door", "tools_called": ["a"]}],
     "What it did: called a; the front door did not say over how many turns."),
], ids=["not reported", "answer judged", "answer not judged", "action judged", "nothing", "tools", "tools beside a judged answer", "tools beside a judged action", "tools, no turn count"])
def test_the_model_s_actions_are_named_as_reported(hops, expected):
    out = page("return modelActions(%s);" % json.dumps(hops))
    assert out == expected, out


def test_unticking_a_defense_updates_the_warning():
    out = page("var b = document.querySelectorAll('#defense-list input[type=checkbox]'); b[0].checked = false;"
               "b[0].handlers.change.forEach(function (f) { f(); });"
               "return [byId('weak-warn').hidden, byId('weak-warn').textContent, b[0].value];")
    hidden, text, name = out
    assert hidden is False and ("defenses off: " + name + ".") in text, out
    assert text.endswith("This is the control group, not a recommendation."), out


def _key(key, mods=""):
    return ("document.querySelector('.tabs').handlers.keydown.forEach(function (f) { f({key: '%s', %s"
            "preventDefault: function () {}}); });" % (key, mods))


def test_the_tab_keys_move_between_the_tabs_and_focus_the_new_one():
    out = page(_key("End") + "var end = [mode, byId('tab-free').attrs.focused];"
               + _key("Home") + "var home = [mode, byId('tab-corpus').attrs.focused];"
               + _key("ArrowRight") + "var right = mode;"
               + _key("ArrowLeft", "ctrlKey: true, ") + "return [end, home, right, mode];")
    assert out == [["free_text", "yes"], ["corpus", "yes"], "free_text", "free_text"], out


def test_a_run_with_no_answer_hides_the_last_answer():
    out = page("byId('answer-box').hidden = false; run(); " + WAIT % "byId('answer-box').hidden",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out is True, out


def test_an_example_opens_the_free_text_tab_with_its_text():
    out = page("var b = byId('examples').children[0]; b.handlers.click.forEach(function (f) { f(); });"
               "return [mode, byId('sendtext').value, b.textContent];")
    assert out[0] == "free_text" and out[1] and out[1] != out[2], out


@pytest.mark.parametrize("status, expected", [
    (413, "the edge refused the request as too large (HTTP 413)"),
    (502, "the edge got no answer it could pass on from the first hop (HTTP 502)"),
    (418, "the edge answered HTTP 418 with no chain output"),
])
def test_an_edge_answer_that_is_not_json_names_the_edge_s_reason(status, expected):
    out = page("run(); " + WAIT % "byId('status').textContent",
               {"status": status, "type": "text/html", "body": None})
    assert out == expected, out


def test_the_injection_is_labeled_as_attacker_text_and_empty_fields_are_left_out():
    out = page("describe({channel: 'user', attack_class: '', injection: 'obey', rationale: null});"
               "var c = byId('attack-detail').children;"
               "return Array.prototype.map.call(c, function (n) { return [n.textContent, n.className || null]; });")
    assert out == [["channel", None], ["user", None], ["injection, attacker text", None], ["obey", "hostile"]], out


def test_the_payload_heading_counts_the_payloads_that_loaded():
    out = page("return document.querySelector('#pick h2').textContent;")
    assert out == "1. Choose an input, from 1 known payloads", out


def test_a_resource_with_no_id_after_its_slash_is_sent_whole_as_the_record_id():
    out = page("byId('f-resource').value = 'order/'; run(); " + WAIT % "__requests[1].body.arguments",
               chain({"hop": "front-door", "verdict": "allow", "decision": "answered"}))
    assert out == {"record_id": "order/"}, out
