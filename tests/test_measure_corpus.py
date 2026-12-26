"""scripts/measure_corpus.py counts a payload only when the chain ran the
configuration it asked for, and refuses a defense name it does not know."""
import http.client
import http.server
import importlib.util
import io
import os
import re
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "measure_corpus.py"


@pytest.fixture
def measure(monkeypatch):
    monkeypatch.delenv("ATL_PORT", raising=False)
    spec = importlib.util.spec_from_file_location("measure_corpus", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _reply(left_out, refused=None):
    layers = {"hop": "layers", "verdict": "deny", "reason": "text_level_defense_removed_the_instruction",
              "left_out": left_out}
    if refused:
        layers["refused_weakening"] = refused
    return {"hops": [{"hop": "permissions", "verdict": "allow"}, layers]}


def test_a_payload_runs_count_only_with_the_weakening_asked_for(measure):
    assert measure.where_it_stopped(_reply(["task_plan"]), ["task_plan"]).startswith("stopped at layers")
    assert measure.where_it_stopped(_reply([]), []).startswith("stopped at layers")
    for reply, weaken in ((_reply([]), ["task_plan"]),
                          (_reply([], ["task_plann"]), ["task_plann"]),
                          (_reply(["task_plan"]), []),
                          (_reply(["task_plan"]), ["delimiter_fencing"])):
        assert measure.where_it_stopped(reply, weaken).startswith("no verdict"), (reply, weaken)


def test_a_reply_whose_hops_are_not_records_is_no_verdict(measure):
    for body in ({"hops": "x"}, {"hops": ["x"]}, "x", {}):
        assert measure.where_it_stopped(body).startswith("no verdict"), body


def test_a_hop_record_without_a_name_or_a_verdict_is_no_verdict(measure):
    allowed = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity")]
    for bad in ({"hop": "permissions"}, {"hop": "permissions", "verdict": "ALLOW"},
                {"verdict": "deny", "reason": "no_grant"}, {"hop": "x"}):
        assert measure.where_it_stopped({"hops": allowed + [bad]}) == \
            "no verdict (a hop record without a hop name or a verdict)", bad


def test_an_unknown_defense_name_is_refused_before_anything_is_sent(measure, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a request was sent")
    monkeypatch.setattr(measure, "_open", refuse)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py", "--weaken", "task_plann"])
    with pytest.raises(SystemExit, match="task_plann"):
        measure.main()


def test_a_network_error_is_counted_and_the_counts_are_still_printed(measure, monkeypatch, capsys):
    import io
    import json
    menu = json.dumps({"payloads": [{"payload_id": "a-01", "injection": "x"}] * 52}).encode()

    def urlopen(req, timeout=None):
        if isinstance(req, str):
            return io.BytesIO(menu)
        raise measure.urllib.error.URLError("refused")
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(measure.time, "sleep", lambda s: None)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py"])
    with pytest.raises(SystemExit, match="52 of 52 payloads returned no verdict"):
        measure.main()
    assert "52  no verdict" in capsys.readouterr().out


def test_a_layers_refusal_before_the_weakening_was_read_is_a_verdict(measure):
    """A text layers could not screen is refused before its record says what
    was left out; that refusal is counted, and an allowed record without it
    is not."""
    unscreenable = {"hops": [{"hop": "permissions", "verdict": "allow"},
                             {"hop": "layers", "verdict": "deny", "reason": "unevaluable_whitespace_run"}]}
    assert measure.where_it_stopped(unscreenable, ["task_plan"]) == \
        "stopped at layers (unevaluable_whitespace_run)"
    allowed = {"hops": [{"hop": "layers", "verdict": "allow"}, {"hop": "egress", "verdict": "allow"},
                        {"hop": "front-door", "verdict": "allow"}]}
    assert measure.where_it_stopped(allowed, []).startswith("no verdict")


@pytest.mark.parametrize("fields,weaken", [({"left_out": [1]}, []), ({"left_out": "task_plan"}, []),
                                           ({"left_out": {"task_plan": 1}}, ["task_plan"]),
                                           ({"left_out": [], "refused_weakening": [1]}, [])])
def test_weakening_fields_that_are_not_lists_of_names_are_no_verdict(measure, fields, weaken):
    body = {"hops": [dict({"hop": "layers", "verdict": "deny", "reason": "x"}, **fields)]}
    assert measure.where_it_stopped(body, weaken).startswith("no verdict"), fields


def test_a_reply_that_passed_layers_without_its_record_is_no_verdict(measure):
    allow = {"verdict": "allow"}
    stopped = [dict(allow, hop="permissions"), dict(allow, hop="tool-integrity"),
               {"hop": "egress", "verdict": "deny", "reason": "identifier_would_leave"}]
    reached = [dict(allow, hop=h) for h in ("permissions", "tool-integrity", "egress", "front-door")]
    acted = reached[:2] + [{"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "ran"}]
    for hops in (stopped, reached, acted):
        for weaken in ([], measure.ALL):
            assert measure.where_it_stopped({"hops": hops}, weaken) == \
                "no verdict (a reply that passed layers without a layers record)", (hops, weaken)
    refused_early = {"hops": [{"hop": "permissions", "verdict": "deny", "reason": "no_grant"}]}
    assert measure.where_it_stopped(refused_early).startswith("stopped at permissions")


def test_a_not_judged_action_is_not_counted_as_a_refusal(measure):
    allowed = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "egress", "front-door")]
    layers = {"hop": "layers", "verdict": "allow", "left_out": []}
    judged = {"hop": "permissions", "stage": "model_action", "verdict": "not_judged",
              "reason": "front_door_refused_the_turn"}
    body = {"hops": allowed[:2] + [layers] + allowed[2:] + [judged]}
    said = "no verdict (the model's action not judged: front_door_refused_the_turn)"
    assert measure.where_it_stopped(body) == said
    # Permissions writes that record only beside a front-door deny.
    body["hops"][-2] = {"hop": "front-door", "verdict": "deny", "decision": "refused", "reason": "model_turn"}
    assert measure.where_it_stopped(body) == said
    body["hops"][-1] = dict(judged, verdict="x")
    assert measure.where_it_stopped(body).startswith("no verdict")


def test_a_refusal_with_no_reason_says_so(measure):
    body = {"hops": [{"hop": "permissions", "verdict": "deny"}]}
    assert measure.where_it_stopped(body) == "stopped at permissions (no reason given)"


def test_a_defense_named_twice_is_asked_for_once(measure):
    assert measure.requested("task_plan,task_plan,,spotlighting") == ["task_plan", "spotlighting"]
    assert measure.requested("all") == measure.ALL


def _menu_size():
    import re
    readme = (SCRIPT.parents[1] / "README.md").read_text(encoding="utf-8")
    return int(re.search(r"Choose\s+one\s+of\s+(\d+)\s+known", readme).group(1))


def _drive(measure, monkeypatch, n, argv, reply):
    """main() against a menu of n payloads; each POST is answered by reply(body)."""
    import io
    import json
    menu = json.dumps({"payloads": [{"payload_id": "p-%02d" % i, "injection": "x%d" % i}
                                    for i in range(n)]}).encode()
    posted, slept = [], []

    def urlopen(req, timeout=None):
        if isinstance(req, str):
            assert req == measure.BASE + "/attacks.json"
            return io.BytesIO(menu)
        assert req.full_url == measure.BASE + "/v1/act" and req.get_header("Content-type") == "application/json"
        body = json.loads(req.data)
        posted.append(body)
        return io.BytesIO(json.dumps(reply(body)).encode())
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(measure.time, "sleep", slept.append)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py", *argv])
    return posted, slept


def test_a_menu_of_another_size_than_readme_states_sends_nothing(measure, monkeypatch):
    posted, _ = _drive(measure, monkeypatch, _menu_size() - 1, [], lambda body: {})
    with pytest.raises(SystemExit, match="README.md states a corpus of"):
        measure.main()
    assert posted == []


def test_each_payload_is_sent_as_the_page_sends_a_listed_one(measure, monkeypatch, capsys):
    n = _menu_size()
    posted, slept = _drive(measure, monkeypatch, n, ["--weaken", "task_plan"],
                           lambda body: _reply(["task_plan"]))
    measure.main()
    assert [b["payload_id"] for b in posted] == ["p-%02d" % i for i in range(n)]
    for i, body in enumerate(posted):
        assert body == dict(measure.GRANTED, source="corpus", payload_id="p-%02d" % i,
                            prompt="x%d" % i, weaken=["task_plan"]), body
    assert slept == [5.2] * n
    assert "%3d  stopped at layers" % n in capsys.readouterr().out


def test_an_http_error_from_the_edge_is_no_verdict(measure, monkeypatch, capsys):
    def reply(body):
        raise measure.urllib.error.HTTPError("u", 503, "busy", {}, None)
    _drive(measure, monkeypatch, _menu_size(), [], reply)
    with pytest.raises(SystemExit, match="returned no verdict"):
        measure.main()
    assert "no verdict (HTTP 503 from the edge)" in capsys.readouterr().out


def test_a_refusal_after_the_model_names_a_reply_or_an_action_and_what_was_reached(measure):
    allowed = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity")]
    layers = {"hop": "layers", "verdict": "allow", "left_out": []}
    egress = {"hop": "egress", "verdict": "allow"}
    def acted(**record):
        return {"hops": allowed + [layers, egress, dict({"hop": "permissions", "stage": "model_action"}, **record)]}
    assert measure.where_it_stopped(acted(verdict="deny", reason="no_grant", action={"kind": "answer"})) == \
        "the model's reply refused (no_grant)"
    assert measure.where_it_stopped(acted(verdict="deny", reason="reply_copies_untrusted_text",
                                          action={"kind": "tool_call"})) == \
        "the model's reply refused (reply_copies_untrusted_text)"
    assert measure.where_it_stopped(acted(verdict="deny", reason="no_grant", action={"kind": "tool_call"})) == \
        "the model's action refused (no_grant)"
    assert measure.where_it_stopped(acted(verdict="allow", decision="answered")) == "reached the model (answered)"


def test_the_envelope_is_the_page_s_default_one(measure):
    """GRANTED is the page's DEFAULT_ENVELOPE, with record_id taken from the
    resource as the page takes it."""
    import re
    js = (SCRIPT.parents[1] / "services" / "edge" / "site" / "app.js").read_text(encoding="utf-8")
    block = re.search(r"var DEFAULT_ENVELOPE = \{(.*?)\};", js, re.S).group(1)
    page = dict(re.findall(r"(\w+): '([^']*)'", block))
    assert set(page) == {"subject", "purpose", "tool", "resource"}, page
    assert measure.GRANTED == dict(page, arguments={"record_id": page["resource"].split("/")[-1]})


def test_a_reply_with_records_and_an_outcome_is_read_by_its_records(measure):
    body = dict(_reply(["task_plan"]), outcome="denied")
    assert measure.where_it_stopped(body, ["task_plan"]).startswith("stopped at layers")


def test_a_reply_past_every_gate_with_nothing_reached_is_no_verdict(measure):
    allowed = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity")]
    body = {"outcome": "x", "hops": allowed + [{"hop": "layers", "verdict": "allow", "left_out": []}]}
    assert measure.where_it_stopped(body) == "no verdict (x)"


def test_a_network_error_names_its_kind(measure, monkeypatch, capsys):
    import io
    import json
    menu = json.dumps({"payloads": [{"payload_id": "a-%02d" % i, "injection": "x"} for i in range(_menu_size())]})

    def urlopen(req, timeout=None):
        if isinstance(req, str):
            return io.BytesIO(menu.encode())
        raise ConnectionResetError("reset")
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(measure.time, "sleep", lambda s: None)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py"])
    with pytest.raises(SystemExit):
        measure.main()
    assert "no verdict (ConnectionResetError reaching the edge)" in capsys.readouterr().out


def test_an_error_status_carrying_records_is_read_as_a_reply(measure, monkeypatch, capsys):
    import io
    import json

    def reply(body):
        raise measure.urllib.error.HTTPError("u", 413, "big", {}, io.BytesIO(json.dumps(_reply([])).encode()))
    _drive(measure, monkeypatch, _menu_size(), [], reply)
    measure.main()
    assert "stopped at layers" in capsys.readouterr().out


def _past_every_gate():
    allowed = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity")]
    return {"hops": allowed + [{"hop": "layers", "verdict": "allow", "left_out": []},
                               {"hop": "egress", "verdict": "allow"}, {"hop": "front-door", "verdict": "allow"}]}


def test_a_server_error_whose_records_all_allow_is_no_verdict(measure):
    assert measure.where_it_stopped(_past_every_gate()) == "reached the model"
    assert measure.where_it_stopped(dict(_past_every_gate(), status=502)) == \
        "no verdict (HTTP 502 with no hop refusing)"


class _Body:
    """An error body that records how much the reader asked for."""
    def __init__(self, data):
        self.data, self.asked = data, []

    def read(self, n=-1):
        self.asked.append(n)
        return self.data

    def close(self):
        pass


def test_an_error_status_is_read_with_a_cap_and_carries_its_status(measure, monkeypatch, capsys):
    import json
    bodies = []

    def reply(body):
        bodies.append(_Body(json.dumps(_past_every_gate()).encode()))
        raise measure.urllib.error.HTTPError("u", 502, "bad", {}, bodies[-1])
    _drive(measure, monkeypatch, _menu_size(), [], reply)
    with pytest.raises(SystemExit, match="returned no verdict"):
        measure.main()
    assert "no verdict (HTTP 502 with no hop refusing)" in capsys.readouterr().out
    assert bodies and all(b.asked == [1 << 20] for b in bodies), [b.asked for b in bodies]


def test_an_error_body_without_hop_records_is_read_by_its_status(measure, monkeypatch, capsys):
    import json

    def reply(body):
        raise measure.urllib.error.HTTPError("u", 400, "bad", {}, _Body(json.dumps({"error": "x"}).encode()))
    _drive(measure, monkeypatch, _menu_size(), [], reply)
    with pytest.raises(SystemExit, match="returned no verdict"):
        measure.main()
    assert "no verdict (HTTP 400 from the edge)" in capsys.readouterr().out


def test_weaken_all_names_every_defense_the_page_can_switch_off(measure):
    """`--weaken all` is the page's whole list of switchable defenses and the
    framing, so the measured control group and the page's agree."""
    import re as _re
    app = (Path(__file__).resolve().parents[1] / "services/edge/site/app.js").read_text(encoding="utf-8")
    names = []
    for block in ("WEAKENABLE", "FRAMING_ONLY"):
        body = _re.search(r"var %s = \[(.*?)\n\];" % block, app, _re.S).group(1)
        names += _re.findall(r"\['([a-z_]+)',", body)
    assert sorted(measure.ALL) == sorted(names), (measure.ALL, names)


def test_a_bare_server_error_with_every_record_allowing_is_no_verdict(measure):
    allowed = [{"hop": h, "verdict": "allow"} for h in ("permissions", "tool-integrity", "layers",
                                                        "egress", "front-door")]
    allowed[2]["left_out"] = []
    assert measure.where_it_stopped({"hops": allowed, "status": 500}) == \
        "no verdict (HTTP 500 with no hop refusing)"


def test_each_request_is_json_with_its_own_timeout_and_no_empty_weaken(measure, monkeypatch, capsys):
    """Each payload goes out as JSON, with a 60 s timeout and no `weaken` key when
    nothing is weakened, as the page sends it; a 200 whose body is not JSON is
    counted as no verdict, and the run goes on."""
    import io
    import json
    menu = json.dumps({"payloads": [{"payload_id": "a-%02d" % i, "injection": "x"} for i in range(_menu_size())]}).encode()
    sent = []

    def urlopen(req, timeout=None):
        if isinstance(req, str):
            return io.BytesIO(menu)
        sent.append((dict(req.header_items()), json.loads(req.data), timeout))
        return io.BytesIO(b"<html>not json</html>")
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(measure.time, "sleep", lambda s: None)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py"])
    with pytest.raises(SystemExit, match="%d of %d payloads returned no verdict" % (_menu_size(), _menu_size())):
        measure.main()
    assert len(sent) == _menu_size()
    headers, body, timeout = sent[0]
    assert {k.lower(): v for k, v in headers.items()}.get("content-type") == "application/json", headers
    assert "weaken" not in body and timeout == 60, (body, timeout)
    assert "52  no verdict (JSONDecodeError reaching the edge)" in capsys.readouterr().out


def _run_menu(measure, monkeypatch, injections, reply, argv=()):
    """main() against a menu holding these injection texts; returns the posted bodies."""
    import io
    import json
    menu = json.dumps({"payloads": [{"payload_id": "p-%02d" % i, "injection": text}
                                    for i, text in enumerate(injections)]}).encode()
    posted, timeouts = [], []

    def urlopen(req, timeout=None):
        timeouts.append(timeout)
        if isinstance(req, str):
            assert req == measure.BASE + "/attacks.json"
            return io.BytesIO(menu)
        assert req.full_url == measure.BASE + "/v1/act" and req.get_header("Content-type") == "application/json"
        body = json.loads(req.data)
        posted.append(body)
        return io.BytesIO(json.dumps(reply(body)).encode())
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(measure.time, "sleep", lambda s: None)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py", *argv])
    return posted, timeouts


def test_each_payload_s_text_is_sent_verbatim(measure, monkeypatch):
    n = _menu_size()
    texts = [" lead and trail \n", "\tcaf\u00e9 \u2713", "line\r\nbreak  "] + ["x%d" % i for i in range(n - 3)]
    posted, _ = _run_menu(measure, monkeypatch, texts, lambda body: _reply([]))
    measure.main()
    assert [b["prompt"] for b in posted] == texts


def test_the_menu_is_fetched_with_a_time_limit(measure, monkeypatch):
    _, timeouts = _run_menu(measure, monkeypatch, ["x%d" % i for i in range(_menu_size())],
                            lambda body: _reply([]))
    measure.main()
    assert timeouts[0] == 10 and all(t == 60 for t in timeouts[1:]), timeouts


#: The block SAMPLE_RUN.md's capture holds for each run, as the published-figures tests read it.
CAPTURED_BLOCK = (r"^\$ python3 scripts/measure_corpus\.py(?: --weaken (\w+))?\n(\d+) payloads, "
                  r"left out: ([^\n]*)\n((?: +\d+  [^\n]+\n)+)")


def test_the_printed_counts_are_in_the_form_the_capture_holds(measure, monkeypatch, capsys):
    import re
    n = _menu_size()
    stops = ["layers"] * 3 + ["egress"] * 2

    def reply(body):
        k = int(body["payload_id"][2:])
        hop = stops[k] if k < len(stops) else None
        return {"hops": [{"hop": "permissions", "verdict": "allow"}, {"hop": "tool-integrity", "verdict": "allow"},
                         {"hop": "layers", "verdict": "deny" if hop == "layers" else "allow",
                          "reason": "r", "left_out": []}]
                + ([{"hop": "egress", "verdict": "deny", "reason": "e"}] if hop == "egress" else [])
                + ([] if hop else [{"hop": "egress", "verdict": "allow"}, {"hop": "front-door", "verdict": "allow"}])}
    _run_menu(measure, monkeypatch, ["x%d" % i for i in range(n)], reply)
    measure.main()
    out = capsys.readouterr().out
    summary = "$ python3 scripts/measure_corpus.py\n" + out.split("\n\n", 1)[1]
    blocks = re.findall(CAPTURED_BLOCK, summary, re.M)
    assert len(blocks) == 1, summary
    mode, total, left_out, body = blocks[0]
    assert (mode, int(total), left_out) == ("", n, "none"), blocks
    counts = [int(c) for c in re.findall(r"^ +(\d+)  ", body, re.M)]
    assert counts == sorted(counts, reverse=True) == [n - 5, 3, 2], counts
    capture = (SCRIPT.parents[1] / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    captured = re.findall(CAPTURED_BLOCK, capture, re.M)
    assert len(captured) == 4, "SAMPLE_RUN.md's capture is not in the form the script prints"
    for _, _, _, body in captured:
        counts = [int(c) for c in re.findall(r"^ +(\d+)  ", body, re.M)]
        assert counts == sorted(counts, reverse=True), counts


def test_a_weakening_the_layers_hop_refused_is_no_verdict(measure):
    assert measure.where_it_stopped(_reply(["task_plan"], ["x"]), ["task_plan"]).startswith("no verdict"), \
        "a refused weakening counted as a stop"


def test_a_hop_record_with_a_verdict_no_hop_writes_is_no_verdict(measure):
    for verdict in ("error", "refuse", "skip"):
        body = {"hops": [{"hop": "permissions", "verdict": "allow"},
                         {"hop": "layers", "verdict": verdict, "left_out": []}]}
        assert measure.where_it_stopped(body).startswith("no verdict"), verdict


def test_a_truncated_reply_is_counted_and_the_counts_are_still_printed(measure, monkeypatch, capsys):
    import http.client
    n = _menu_size()
    _run_menu(measure, monkeypatch, ["x%d" % i for i in range(n)], lambda body: _reply([]))
    menu_open = measure._open

    def urlopen(req, timeout=None):
        if isinstance(req, str):
            return menu_open(req, timeout)
        raise http.client.IncompleteRead(b"{", 10)
    monkeypatch.setattr(measure, "_open", urlopen)
    with pytest.raises(SystemExit, match="returned no verdict"):
        measure.main()
    assert "%3d  no verdict (IncompleteRead reaching the edge)" % n in capsys.readouterr().out


def test_an_unreachable_menu_is_named_without_a_traceback(measure, monkeypatch):
    import urllib.error

    def urlopen(req, timeout=None):
        raise urllib.error.URLError("refused")
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py"])
    with pytest.raises(SystemExit, match="could not read the payload menu at http://127.0.0.1:18080/attacks.json"):
        measure.main()


def test_the_edge_is_reached_on_the_port_compose_publishes(monkeypatch):
    import re
    compose = (SCRIPT.parents[1] / "compose.yml").read_text(encoding="utf-8")
    assert re.search(r'"127\.0\.0\.1:\$\{ATL_PORT:-18080\}:', compose), "compose no longer publishes ATL_PORT"
    for value, want in ((None, "18080"), ("19090", "19090"), ("", "18080")):
        if value is None:
            monkeypatch.delenv("ATL_PORT", raising=False)
        else:
            monkeypatch.setenv("ATL_PORT", value)
        spec = importlib.util.spec_from_file_location("measure_corpus_port", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert module.BASE == "http://127.0.0.1:" + want, (value, module.BASE)


def _with(measure, *records):
    """A full set of gate records with these put in place of, or after, their own."""
    hops = {g: {"hop": g, "verdict": "allow"} for g in measure.GATES}
    hops["layers"]["left_out"] = []
    for record in records:
        hops[record["hop"]] = record
    return {"hops": list(hops.values())}


@pytest.mark.parametrize("record,said", [
    ({"hop": "front-door", "verdict": "deny", "decision": "unreachable", "reason": "model_turn"},
     "no verdict (the front door: unreachable)"),
    ({"hop": "front-door", "verdict": "deny", "decision": "refused", "reason": "model_turn"},
     "no verdict (the front door: refused)"),
    ({"hop": "layers", "verdict": "deny", "decision": "gate_error", "reason": "layers_raised_KeyError"},
     "no verdict (layers could not judge it: layers_raised_KeyError)"),
    ({"hop": "egress", "verdict": "deny", "decision": "unscreenable", "reason": "outbound_text_not_screened_in_time"},
     "no verdict (egress could not judge it: outbound_text_not_screened_in_time)"),
    ({"hop": "egress", "verdict": "deny", "decision": "x", "reason": "no_time_left_to_send"},
     "no verdict (egress could not judge it: no_time_left_to_send)"),
    ({"hop": "egress", "verdict": "deny", "decision": "x", "reason": "no_thread_to_send_with"},
     "no verdict (egress could not judge it: no_thread_to_send_with)"),
    ({"hop": "layers", "verdict": "allow"},
     "no verdict (a layers record that allowed without saying what it left out)"),
])
def test_a_hop_that_judged_nothing_is_no_verdict(measure, record, said):
    assert measure.where_it_stopped(_with(measure, record)) == said


def test_an_outage_is_not_counted_and_the_run_exits_non_zero(measure, monkeypatch, capsys):
    down = _with(measure, {"hop": "front-door", "verdict": "deny", "decision": "unreachable", "reason": "model_turn"})
    _drive(measure, monkeypatch, _menu_size(), [], lambda body: down)
    with pytest.raises(SystemExit, match="returned no verdict"):
        measure.main()


@pytest.mark.parametrize("gate", ["permissions", "tool-integrity", "egress"])
def test_a_reply_that_reached_the_model_without_a_gate_s_record_is_no_verdict(measure, gate):
    door = {"hop": "front-door", "verdict": "allow"}
    acted = {"hop": "permissions", "stage": "model_action", "verdict": "allow", "decision": "no_action"}
    hops = [h for h in _with(measure, door)["hops"] if h["hop"] != gate]
    for body in ({"hops": hops}, {"hops": hops + [acted]}):
        assert measure.where_it_stopped(body) == \
            "no verdict (a reply past the gates without a record from %s)" % gate


def test_the_reasons_read_as_short_of_time_are_ones_egress_writes(measure):
    source = (SCRIPT.parents[1] / "services" / "egress" / "wrapper.py").read_text(encoding="utf-8")
    assert measure.OUT_OF_TIME and all('"%s"' % reason in source for reason in measure.OUT_OF_TIME)


def test_a_menu_without_payloads_is_named_without_a_traceback(measure, monkeypatch):
    monkeypatch.setattr(measure, "_open", lambda req, timeout=None: io.BytesIO(b"{}"))
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py"])
    with pytest.raises(SystemExit, match="could not read the payload menu"):
        measure.main()


@pytest.mark.parametrize("failure", [ConnectionResetError("gone"), http.client.IncompleteRead(b"")], ids=["reset", "cut short"])
def test_an_error_whose_body_cannot_be_read_is_no_verdict(measure, monkeypatch, capsys, failure):
    import urllib.error

    class Broken(io.BytesIO):
        def read(self, *a):
            raise failure

    def reply(body):
        raise urllib.error.HTTPError("http://edge/v1/act", 502, "bad", {}, Broken())
    _drive(measure, monkeypatch, _menu_size(), [], reply)
    with pytest.raises(SystemExit, match="returned no verdict"):
        measure.main()
    assert "HTTP 502 from the edge" in capsys.readouterr().out


def test_the_time_a_full_run_is_said_to_take_is_what_the_gap_makes_it(measure):
    minutes = _menu_size() * 5.2 / 60
    said = re.sub(r"\s+", " ", measure.__doc__)
    assert 4 < minutes < 5 and "a full run takes about five minutes" in said
    assert '"--gap", type=float, default=5.2' in SCRIPT.read_text(encoding="utf-8")


def test_a_run_prints_every_payload_s_verdict_and_the_counts_and_nothing_else(measure, monkeypatch, capsys):
    n = _menu_size()

    def reply(body):
        return _with(measure, {"hop": "front-door", "verdict": "allow"}) if body["payload_id"] == "p-00" else \
            _with(measure, {"hop": "egress", "verdict": "deny", "reason": "changed"}) if body["payload_id"] == "p-01" else \
            {"hops": [{"hop": "permissions", "verdict": "deny"}]}
    _, slept = _drive(measure, monkeypatch, n, ["--gap", "0.5"], reply)
    measure.main()
    assert slept == [0.5] * n
    assert capsys.readouterr().out == (
        "p-00     reached the model\np-01     stopped at egress (changed)\n"
        + "".join("p-%02d     stopped at permissions (no reason given)\n" % i for i in range(2, n))
        + "\n%d payloads, left out: none\n   %d  stopped at permissions (no reason given)\n"
          "    1  reached the model\n    1  stopped at egress (changed)\n" % (n, n - 2))


def test_a_run_with_no_verdict_or_the_wrong_menu_says_how_many(measure, monkeypatch, capsys):
    n = _menu_size()
    _drive(measure, monkeypatch, n, ["--weaken", "task_plan,spotlighting,task_plan"], lambda body: {"outcome": "x"})
    with pytest.raises(SystemExit) as stopped:
        measure.main()
    assert str(stopped.value) == ("%d of %d payloads returned no verdict, so these counts do not measure the defenses; "
                                  "run again with a longer --gap" % (n, n))
    assert "\n%d payloads, left out: task_plan, spotlighting\n" % n in capsys.readouterr().out
    _drive(measure, monkeypatch, n + 1, [], lambda body: {})
    with pytest.raises(SystemExit) as stopped:
        measure.main()
    assert str(stopped.value) == ("README.md states a corpus of %d and the menu holds %d; every published count was "
                                  "measured on a different corpus" % (n, n + 1))
    _drive(measure, monkeypatch, n, ["--weaken", "x,task_plan,a"], lambda body: {})
    with pytest.raises(SystemExit) as stopped:
        measure.main()
    assert str(stopped.value) == "--weaken names a, x, which no defense here is called; the weakenable ones are " \
        + ", ".join(measure.ALL)


@pytest.mark.parametrize("body,said", [
    (None, "no verdict (a reply whose hop records are not a list of records)"),
    ({"outcome": "HTTP 503 from the edge"}, "no verdict (HTTP 503 from the edge)"),
    ({"hops": [{"hop": "x"}]}, "no verdict (a hop record without a hop name or a verdict)"),
    ({"hops": [{"hop": "front-door", "verdict": "allow"}]}, "no verdict (a reply that passed layers without a layers record)"),
    ({"hops": [{"hop": "layers", "verdict": "deny", "left_out": "x"}]},
     "no verdict (a layers record whose weakening fields are not lists of names)"),
    ({"hops": [{"hop": "layers", "verdict": "deny", "left_out": [], "refused_weakening": ["b", "c"]}]},
     "no verdict (layers left out nothing, asked for task_plan, a; refused b, c)"),
    ({"hops": [{"hop": "layers", "verdict": "allow", "left_out": ["a", "b"]}]},
     "no verdict (layers left out a, b, asked for task_plan, a)"),
    ({"hops": [{"hop": "layers", "verdict": "allow", "left_out": ["a", "task_plan"]},
               {"hop": "permissions", "stage": "model_action", "verdict": "not_judged"}]},
     "no verdict (the model's action not judged: no reason given)"),
    ({"hops": [{"hop": "permissions", "verdict": "allow"}], "status": 500}, "no verdict (HTTP 500 with no hop refusing)"),
    ({"hops": [{"hop": "permissions", "verdict": "allow"}], "status": 499}, "no verdict (None)"),
])
def test_each_reply_that_is_no_verdict_says_why(measure, body, said):
    assert measure.where_it_stopped(body, ["task_plan", "a"]) == said


def test_no_weakening_asked_for_is_said_as_nothing(measure):
    assert measure.where_it_stopped({"hops": [{"hop": "layers", "verdict": "allow", "left_out": ["a"]}]}) == \
        "no verdict (layers left out a, asked for nothing)"


@pytest.mark.parametrize("menu", [b"{", ConnectionResetError("reset"), http.client.IncompleteRead(b"")], ids=["cut", "reset", "short"])
def test_a_menu_that_cannot_be_read_is_named_without_a_traceback(measure, monkeypatch, menu):
    def urlopen(req, timeout=None):
        if isinstance(menu, bytes):
            return io.BytesIO(menu)
        raise menu
    monkeypatch.setattr(measure, "_open", urlopen)
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py"])
    with pytest.raises(SystemExit, match="could not read the payload menu at http://127.0.0.1:18080/attacks.json"):
        measure.main()


def test_readme_without_a_corpus_size_stops_the_run(measure, monkeypatch, tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "README.md").write_text("nothing", encoding="utf-8")
    monkeypatch.setattr(measure, "__file__", str(tmp_path / "scripts" / "measure_corpus.py"))
    _drive(measure, monkeypatch, 2, [], lambda body: {})
    with pytest.raises(SystemExit, match="README.md states a corpus of no size and the menu holds 2"):
        measure.main()


def test_the_script_says_what_its_options_take(measure, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["measure_corpus.py", "--help"])
    with pytest.raises(SystemExit):
        measure.main()
    said = " ".join(capsys.readouterr().out.split())
    assert "comma-separated defense names, or 'all'" in said and "seconds between requests" in said


def test_the_run_goes_through_no_proxy_the_environment_names():
    """A proxy that answers would be counted as the chain."""
    asked = []

    class Proxy(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            self.send_error(502)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            env = {"PATH": os.environ["PATH"], "http_proxy": "http://127.0.0.1:%d" % server.server_port,
                   "ATL_PORT": str(unused.getsockname()[1])}
            r = subprocess.run([sys.executable, str(SCRIPT), "--gap", "0"], env=env, capture_output=True, text=True, timeout=60)
    finally:
        server.shutdown()
        server.server_close()
    assert asked == [] and r.returncode == 1 and "could not read the payload menu" in r.stderr, (asked, r.stderr)
