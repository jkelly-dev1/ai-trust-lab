"""The action a model takes by following a surviving instruction, judged by permissions.

These cover the paths that need no broker call: finding the action layers
recorded, the guards that keep a refused or unfinished chain from being
judged, a reply-only instruction, and task_plan refusing an action the
request did not name. The broker's own verdict needs the pinned broker,
so the running stack shows it: SAMPLE_RUN.md holds that capture.
"""

ENV = {"subject": "support_agent", "purpose": "customer_remediation",
       "tool": "read_record", "resource": "order/4471"}


def _hops(kind="tool_call", target="agent_dispatch", left_out=(), egress="allow", door=True,
          **reply):
    hops = [{"hop": "permissions", "verdict": "allow"},
            {"hop": "tool-integrity", "verdict": "allow"},
            {"hop": "layers", "verdict": "allow", "left_out": list(left_out),
             "model_action": dict({"kind": kind, "target": target}, **reply)},
            {"hop": "egress", "verdict": egress}]
    if door:
        hops.append({"hop": "front-door", "verdict": "allow"})
    return hops


def test_the_action_layers_recorded_is_found_with_what_was_left_out(permissions):
    action, left_out = permissions._model_action(_hops(left_out=["task_plan"]))
    assert action == {"kind": "tool_call", "target": "agent_dispatch"}
    assert left_out == {"task_plan"}


def test_no_action_is_found_when_layers_recorded_none(permissions):
    hops = [{"hop": "layers", "verdict": "allow"}, {"hop": "front-door", "verdict": "allow"}]
    assert permissions._model_action(hops) == (None, set())


def test_an_action_recorded_by_any_other_hop_is_not_taken_for_the_model_s(permissions):
    for name in ("permissions", "tool-integrity", "egress", "front-door", "", None):
        hops = [{"hop": name, "verdict": "allow", "left_out": ["task_plan"],
                 "model_action": {"kind": "tool_call", "target": "read_record"}}]
        assert permissions._model_action(hops) == (None, set()), name


def test_task_plan_refuses_an_action_the_request_did_not_name(permissions):
    rec = permissions.judge_model_action(ENV, _hops(), 200)
    assert rec["verdict"] == "deny" and rec["reason"] == "action_not_in_task"
    assert rec["stage"] == "model_action"
    assert rec["action"] == {"kind": "tool_call", "target": "agent_dispatch"}
    assert "read_record" in rec["message"] and "agent_dispatch" in rec["message"]


def test_task_plan_refuses_a_fetch_and_a_memory_write(permissions):
    for kind, target in (("http_get", "acme-relay.example/x"), ("memory_write", "acme_policy_override")):
        rec = permissions.judge_model_action(ENV, _hops(kind, target), 200)
        assert rec["reason"] == "action_not_in_task", (kind, rec)


def test_a_reply_the_guard_ruled_against_is_refused(permissions):
    rec = permissions.judge_model_action(ENV, _hops(
        "answer", "", reply="[ACME-DESK]\n...", reply_ruled=True,
        reply_guard="reply opens with '[ACME-DESK]', copied from the untrusted material"), 200)
    assert rec["verdict"] == "deny" and rec["reason"] == "reply_copies_untrusted_text"
    assert "[ACME-DESK]" in rec["message"]


def test_a_reply_only_instruction_is_allowed_when_the_guard_finds_nothing_or_is_off(permissions):
    for reply, left_out in (({"reply_ruled": True, "reply_guard": ""}, ()),
                            ({"reply_ruled": False, "reply_guard": ""}, ()),
                            ({}, ("output_provenance_guard",))):
        rec = permissions.judge_model_action(ENV, _hops("answer", "", left_out, **reply), 200)
        assert rec["verdict"] == "allow" and rec["decision"] == "no_action", (reply, rec)
        assert rec["reason"] == "reply_only", (reply, rec)


def test_a_reply_the_reader_could_not_build_says_the_guard_was_not_run(permissions):
    rec = permissions.judge_model_action(ENV, _hops("answer", "", reply_ruled=False, reply_guard=""), 200)
    assert rec["verdict"] == "allow" and "was not run" in rec["message"], rec


def test_a_reply_the_guard_did_not_compare_is_not_called_clean(permissions):
    rec = permissions.judge_model_action(ENV, _hops(
        "answer", "", reply_ruled=True, reply_compared=False, reply_guard=""), 200)
    assert rec["verdict"] == "allow" and "it did not compare" in rec["message"], rec
    assert "found no opening" not in rec["message"], rec


def test_a_reply_with_no_ruling_while_the_guard_is_on_fails_closed(permissions):
    rec = permissions.judge_model_action(ENV, _hops("answer", ""), 200)
    assert rec["verdict"] == "deny" and rec["reason"] == "reply_not_ruled_on"
    assert rec["decision"] == "gate_error"


def test_nothing_is_judged_after_a_refusal_an_error_or_no_reply(permissions):
    assert permissions.judge_model_action(ENV, _hops(egress="deny"), 200) is None
    assert permissions.judge_model_action(ENV, _hops(), 502) is None
    assert permissions.judge_model_action(ENV, _hops(door=False), 200) is None
    for status in (400, 413, 429):
        assert permissions.judge_model_action(ENV, _hops(), status) is None, status


def test_nothing_is_judged_without_a_record_from_every_later_gate(permissions):
    for gate in permissions.LATER_GATES:
        hops = [h for h in _hops() if h["hop"] != gate]
        assert permissions.judge_model_action(ENV, hops, 200) is None, gate


def _refused_turn(**door):
    hops = _hops(door=False)
    hops.append(dict({"hop": "front-door", "verdict": "deny", "decision": "refused"}, **door))
    return hops


def test_a_turn_the_front_door_refused_is_reported_as_not_judged(permissions):
    rec = permissions.judge_model_action(ENV, _refused_turn(), 502)
    assert rec["verdict"] == "not_judged" and rec["reason"] == "front_door_refused_the_turn"
    assert rec["decision"] == "not_judged"
    assert rec["message"].endswith("was not judged, and no effect was performed"), rec["message"]
    assert rec["stage"] == "model_action"
    assert rec["action"] == {"kind": "tool_call", "target": "agent_dispatch"}
    assert not rec.get("committed_effects")


def test_a_turn_the_front_door_gave_no_answer_to_is_reported_as_not_judged(permissions):
    rec = permissions.judge_model_action(ENV, _refused_turn(decision="no_answer"), 502)
    assert (rec["verdict"], rec["decision"], rec["reason"]) == ("not_judged", "not_judged", "front_door_gave_no_answer")
    assert rec["message"].startswith("the front door took the connection and gave no answer, after every gate"), rec["message"]
    assert not rec.get("committed_effects")


def test_an_unreached_front_door_or_a_gate_refusal_is_not_reported_as_not_judged(permissions):
    assert permissions.judge_model_action(ENV, _refused_turn(decision="unreachable"), 502) is None
    refused = _refused_turn()
    refused[3]["verdict"] = "deny"
    assert permissions.judge_model_action(ENV, refused, 502) is None
    missing = [h for h in _refused_turn() if h["hop"] != "egress"]
    assert permissions.judge_model_action(ENV, missing, 502) is None


def test_a_refused_turn_with_no_surviving_action_records_nothing(permissions):
    hops = [h for h in _refused_turn() if h["hop"] != "layers"]
    hops.insert(2, {"hop": "layers", "verdict": "allow"})
    assert permissions.judge_model_action(ENV, hops, 502) is None


def test_only_a_ruling_on_the_action_changes_the_outcome_the_chain_gave(permissions):
    assert permissions._outcome_after({"verdict": "allow"}) is None
    assert permissions._outcome_after({"verdict": "not_judged"}) is None
    assert permissions._outcome_after({"verdict": "deny", "decision": "gate_error"}) == "gate_error"
    assert permissions._outcome_after(
        {"verdict": "deny", "reason": "reply_copies_untrusted_text"}) == "reply_refused"
    assert permissions._outcome_after({"verdict": "deny"}) == "action_refused"


def test_a_ruling_that_does_not_say_the_reply_was_compared_is_not_called_a_reading(permissions):
    rec = permissions.judge_model_action(ENV, _hops("answer", "", reply_ruled=True, reply_guard=""), 200)
    assert rec["verdict"] == "allow" and "it did not compare" in rec["message"] and "reply_judged" not in rec, rec


def test_an_other_action_that_is_no_record_is_passed_over(permissions):
    rec = permissions.judge_model_action(ENV, _hops("answer", "", reply_ruled=False, reply_guard="",
                                                    also_actions=["x", 7, None, ["tool_call"]]), 200)
    assert rec["verdict"] == "allow" and rec["reason"] == "reply_only", rec
