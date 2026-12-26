"""How tool-integrity turns the pin store's verdict into its own, which
definition it asks about, and what it approved at start.

The store is replaced by a test-owned stand-in whose verdict the test
chooses, and the component's Verdict by a test enum, so each test measures
the wrapper, not a stub.
"""
import ast
import enum
from pathlib import Path
from types import SimpleNamespace

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "services" / "tool-integrity" / "wrapper.py"


class _Verdict(enum.Enum):
    MATCH = "match"
    CHANGED = "changed"
    UNPINNED = "unpinned"


def _stand_in_store(monkeypatch, tool_integrity, verdict):
    asked = []

    class Store:
        def check(self, identity, definition):
            asked.append((identity, definition))
            return SimpleNamespace(verdict=verdict)
    monkeypatch.setattr(tool_integrity, "Verdict", _Verdict)
    monkeypatch.setattr(tool_integrity, "_store", Store())
    monkeypatch.setattr(tool_integrity, "schema_problem", lambda definition: None)
    monkeypatch.setattr(tool_integrity, "POLICY", SimpleNamespace(label="wire/semantic"))
    monkeypatch.setattr(tool_integrity, "IDENTITY", "the-identity")
    return asked


@pytest.mark.parametrize("verdict, allowed", [(_Verdict.MATCH, True), (_Verdict.CHANGED, False),
                                              (_Verdict.UNPINNED, False)])
def test_only_a_match_is_allowed(tool_integrity, monkeypatch, verdict, allowed):
    _stand_in_store(monkeypatch, tool_integrity, verdict)
    record, forward = tool_integrity.decide({"tool": "read_record"})
    assert forward is allowed and record["verdict"] == ("allow" if allowed else "deny"), record
    assert record["decision"] == record["reason"] == verdict.value, record


def test_the_store_is_asked_about_the_offered_definition_under_the_lab_s_identity(tool_integrity, monkeypatch):
    asked = _stand_in_store(monkeypatch, tool_integrity, _Verdict.CHANGED)
    offered = {"name": "read_record", "description": "edited"}
    tool_integrity.decide({"tool": "read_record", "tool_definition": offered})
    assert asked == [("the-identity", offered)], asked


def test_the_message_says_whether_a_definition_was_compared(tool_integrity, monkeypatch):
    _stand_in_store(monkeypatch, tool_integrity, _Verdict.MATCH)
    offered, _ = tool_integrity.decide({"tool": "read_record",
                                        "tool_definition": {"name": "read_record"}})
    plain, _ = tool_integrity.decide({"tool": "read_record"})
    assert offered["definition_offered"] is True and plain["definition_offered"] is False
    assert offered["message"] == "fingerprint matches the pin on file", offered
    assert plain["message"].startswith("no definition was offered, so none was compared"), plain
    _stand_in_store(monkeypatch, tool_integrity, _Verdict.CHANGED)
    changed, _ = tool_integrity.decide({"tool": "read_record", "tool_definition": {"name": "read_record"}})
    assert changed["message"] == "definition differs from the approved one", changed
    _stand_in_store(monkeypatch, tool_integrity, _Verdict.UNPINNED)
    unpinned, _ = tool_integrity.decide({"tool": "issue_refund"})
    assert unpinned["message"] == "no approval on file for this tool", unpinned


@pytest.mark.parametrize("supplied", [[], "", 0, False, ["x"], "read_record", 3])
def test_a_definition_that_is_not_an_object_is_refused_whatever_its_truth(tool_integrity, supplied):
    definition, problem = tool_integrity.offered({"tool": "read_record", "tool_definition": supplied})
    assert definition is None and problem[0] == "tool_definition_not_an_object", (supplied, problem)


def _module_ast():
    return ast.parse(SOURCE.read_bytes())


def test_the_policy_reads_every_wire_field_with_semantic_canonicalization():
    for node in ast.walk(_module_ast()):
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["POLICY"]:
            assert ast.unparse(node.value) == \
                "PinPolicy(fields=FieldSet.WIRE, canonical=Canonicalization.SEMANTIC)", ast.unparse(node.value)
            return
    raise AssertionError("no POLICY assignment")


def test_every_baseline_definition_is_approved_at_start_and_nothing_is_observed():
    tree = _module_ast()
    loops = [n for n in tree.body if isinstance(n, ast.For) and ast.unparse(n.iter) == "BASELINE"]
    assert len(loops) == 1, "no single loop over BASELINE at module scope"
    (loop,) = loops
    assert len(loop.body) == 1 and ast.unparse(loop.body[0].value).startswith(
        "_store.approve(IDENTITY, %s," % ast.unparse(loop.target)), ast.unparse(loop)
    names = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
             and isinstance(n.value, ast.Name) and n.value.id == "_store"}
    assert names == {"approve", "check"}, names


@pytest.mark.parametrize("tool", ["read_record", "write_note", "send_message"])
def test_every_offered_definition_is_screened_before_the_store_is_asked(tool_integrity, monkeypatch, tool):
    asked = _stand_in_store(monkeypatch, tool_integrity, _Verdict.MATCH)
    hiding = {"type": "object", "$defs": {"A": {"$ref": "#/$defs/A", "description": "only from itself"}}}
    monkeypatch.setattr(tool_integrity, "schema_problem", lambda definition: ("hidden", "m")
                        if definition.get("inputSchema") == hiding else None)
    record, forward = tool_integrity.decide({"tool": tool, "tool_definition": {"name": tool, "inputSchema": hiding}})
    assert not forward and record["decision"] == "unscreenable" and asked == [], record


def test_a_request_with_no_definition_is_checked_with_its_own_tool_s(tool_integrity):
    for definition in tool_integrity.BASELINE:
        assert tool_integrity.offered({"tool": definition["name"]}) == (definition, "")
