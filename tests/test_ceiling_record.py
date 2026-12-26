"""A spend-ceiling refusal records that the spend was authorized and not committed.

The broker permits an action and then a limit refuses it with the reason
`constraint_exceeded`, which covers a per-call cap, a currency rule, a
recipient limit and the per-session spend ceiling, one reason for all four. The permissions hop
marks every such refusal with `ceiling_counts`, because the action was
authorized and then abandoned; no other verdict carries the field.

The broker's result shape is the pinned least-privilege-agent's: a ceiling
refusal is decision "deny" with reason "constraint_exceeded", and a policy
refusal is decision "deny" with reason "no_grant".
"""
from types import SimpleNamespace

import pytest


def _decide(permissions, monkeypatch, allowed, decision, reason):
    result = SimpleNamespace(allowed=allowed, decision=decision,
                             reason=SimpleNamespace(value=reason), message="m")
    monkeypatch.setattr(permissions, "Request", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr(permissions, "_provenance_of", lambda envelope: "user")
    monkeypatch.setattr(permissions, "_broker", SimpleNamespace(handle=lambda request: result))
    monkeypatch.setattr(permissions, "_transport", SimpleNamespace(take=lambda: []))
    return permissions.decide({"subject": "support_agent", "tool": "issue_refund"})


def test_a_ceiling_refusal_says_the_spend_was_authorized_not_committed(permissions, monkeypatch):
    record, allowed, deferred = _decide(permissions, monkeypatch, False, "deny", "constraint_exceeded")
    assert not allowed and deferred == []
    assert record["ceiling_counts"] == "authorized_not_committed", record


@pytest.mark.parametrize("allowed, decision, reason", [
    (True, "allow", "allowed"), (False, "deny", "no_grant"), (False, "deny", "invalid_arguments"),
    (True, "allow", "constraint_exceeded"), (False, "deny", "constraint_exceeded_other"),
    (False, "deny", "a_constraint_exceeded")])
def test_no_other_verdict_carries_the_ceiling_field(permissions, monkeypatch, allowed, decision, reason):
    record, _, _ = _decide(permissions, monkeypatch, allowed, decision, reason)
    assert "ceiling_counts" not in record, record
