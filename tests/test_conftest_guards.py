"""The suite's own guards fail when they should.

conftest.py fails a test that touches an upstream stub, and refuses to start
when a wrapper imports a root that is neither stubbed nor installed. These
call each guard directly, since a test that really touched a stub would fail
for that reason and assert nothing else.
"""
import pytest

import conftest


@pytest.fixture(autouse=True)
def _keep_the_root_check_record():
    """These tests call the root check with made-up roots; what they record is
    not the suite's report, so it is put back."""
    saved = list(conftest._ROOT_CHECKS)
    yield
    conftest._ROOT_CHECKS[:] = saved


def test_a_touch_during_a_test_is_recorded():
    before = len(conftest._TOUCHES)
    conftest._touch("boundary.example")
    recorded = conftest._TOUCHES[before:]
    del conftest._TOUCHES[before:]
    assert recorded == ["boundary.example"]


def test_a_recorded_touch_fails_the_test_that_made_it():
    saved = list(conftest._TOUCHES)
    hook = conftest.pytest_runtest_call(None)
    next(hook)
    conftest._touch("boundary.example")
    with pytest.raises(AssertionError, match="touched the upstream STUBS"):
        hook.send(None)
    conftest._TOUCHES[:] = saved
    conftest._RECORDING[0] = True


def test_an_import_root_that_is_neither_stubbed_nor_installed_is_refused():
    conftest._check_unstubbed_roots({"json"})
    with pytest.raises(RuntimeError, match="no_such_upstream_root"):
        conftest._check_unstubbed_roots({"no_such_upstream_root"})


def test_reading_the_import_surface_runs_the_root_check(monkeypatch):
    checked = []
    monkeypatch.setattr(conftest, "_check_unstubbed_roots", checked.append)
    conftest._upstream_surface()
    assert len(checked) == 1 and isinstance(checked[0], set)


def test_a_root_whose_import_record_cannot_be_read_is_refused(monkeypatch):
    """A root already imported without a spec makes find_spec raise; the
    check names it as unresolvable and goes on."""
    import sys
    import types
    monkeypatch.setitem(sys.modules, "spec_less_upstream_root", types.ModuleType("spec_less_upstream_root"))
    with pytest.raises(RuntimeError, match="spec_less_upstream_root"):
        conftest._check_unstubbed_roots({"spec_less_upstream_root"})


def test_iterating_a_stub_is_recorded_as_a_touch():
    before = len(conftest._TOUCHES)
    saved = conftest._RECORDING[0]
    conftest._RECORDING[0] = True
    try:
        for _ in conftest._named_stub("bench.defenses.TEXT_LEVEL"):
            pass
    finally:
        recorded = conftest._TOUCHES[before:]
        del conftest._TOUCHES[before:]
        conftest._RECORDING[0] = saved
    assert recorded == ["bench.defenses.TEXT_LEVEL.__iter__"]


def test_building_an_upstream_object_from_a_stub_is_recorded_as_a_touch():
    before = len(conftest._TOUCHES)
    saved = conftest._RECORDING[0]
    conftest._RECORDING[0] = True
    try:
        conftest._named_stub("bench.defenses.Request")(task="x", untrusted="y")
    finally:
        recorded = conftest._TOUCHES[before:]
        del conftest._TOUCHES[before:]
        conftest._RECORDING[0] = saved
    assert recorded == ["bench.defenses.Request()"]


def _recorded(operation):
    """The touches `operation` records on a fresh stub, with recording on."""
    stub = conftest._named_stub("bench.defenses.Thing")
    before = len(conftest._TOUCHES)
    saved = conftest._RECORDING[0]
    conftest._RECORDING[0] = True
    try:
        operation(stub)
    finally:
        recorded = conftest._TOUCHES[before:]
        del conftest._TOUCHES[before:]
        conftest._RECORDING[0] = saved
    return recorded


@pytest.mark.parametrize("operation, touch", [
    (lambda s: s.attribute, "bench.defenses.Thing.attribute"),
    (lambda s: s().attribute, "bench.defenses.Thing.attribute"),
    (lambda s: s.__new__(s)(), "bench.defenses.Thing()"),
    (lambda s: len(s), "bench.defenses.Thing.__len__"),
    (lambda s: len(s.__new__(s)), "bench.defenses.Thing.__len__"),
    (lambda s: 1 in s, "bench.defenses.Thing.__contains__"),
    (lambda s: s | conftest._named_stub("bench.defenses.Other"), "bench.defenses.Thing.__or__"),
], ids=["class attribute", "instance attribute", "instance call", "class len", "instance len",
        "membership", "union"])
def test_every_operation_on_a_stub_is_recorded_as_a_touch(operation, touch):
    assert touch in _recorded(operation)


def test_fixture_setup_records_touches():
    """With recording off, the setup hook switches it on, and a touch made in
    setup fails the test through the call hook."""
    saved, saved_touches = conftest._RECORDING[0], list(conftest._TOUCHES)
    try:
        conftest._RECORDING[0] = False
        setup = conftest.pytest_runtest_setup(None)
        next(setup)
        assert conftest._RECORDING[0] is True, "a stub touched in fixture setup would not be recorded"
        conftest._touch("setup.example")
        with pytest.raises(StopIteration):
            setup.send(None)
        assert conftest._RECORDING[0] is False
        call = conftest.pytest_runtest_call(None)
        next(call)
        with pytest.raises(AssertionError, match="setup.example"):
            call.send(None)
        assert conftest._RECORDING[0] is False and conftest._TOUCHES == []
    finally:
        conftest._RECORDING[0], conftest._TOUCHES[:] = saved, saved_touches


def test_a_touch_while_recording_is_off_is_not_recorded():
    saved, saved_touches = conftest._RECORDING[0], list(conftest._TOUCHES)
    try:
        conftest._RECORDING[0] = False
        conftest._touch("off.example")
        assert "off.example" not in conftest._TOUCHES
    finally:
        conftest._RECORDING[0], conftest._TOUCHES[:] = saved, saved_touches


def test_the_root_check_reports_one_line_in_the_terminal_summary():
    saved = list(conftest._ROOT_CHECKS)
    try:
        conftest._ROOT_CHECKS.clear()
        written = []
        reporter = type("Reporter", (), {"write_line": lambda self, line: written.append(line)})()
        conftest.pytest_terminal_summary(reporter)
        assert written == ["conftest: the import-root check did not run (no wrapper was loaded)"]
        conftest._check_unstubbed_roots({"json"})
        written.clear()
        conftest.pytest_terminal_summary(reporter)
        assert written == ["conftest: 1 unstubbed import root(s) checked, 0 unresolvable"]
    finally:
        conftest._ROOT_CHECKS[:] = saved


def test_an_import_optional_to_one_wrapper_is_still_checked_in_another(monkeypatch, tmp_path):
    for service, body in (("a", "try:\n    import foo_missing_pkg\nexcept ImportError:\n    pass\n"),
                          ("b", "import foo_missing_pkg\n")):
        (tmp_path / "services" / service).mkdir(parents=True)
        (tmp_path / "services" / service / "wrapper.py").write_text(body, encoding="utf-8")
    checked = []
    monkeypatch.setattr(conftest, "REPO", tmp_path)
    monkeypatch.setattr(conftest, "_check_unstubbed_roots", checked.append)
    conftest._upstream_surface()
    assert checked == [{"foo_missing_pkg"}]


@pytest.mark.parametrize("handler", ["ImportError", "ModuleNotFoundError", "(ImportError, OSError)"])
def test_an_import_optional_in_every_wrapper_is_not_reported(monkeypatch, tmp_path, handler):
    body = f"try:\n    from foo_missing_pkg import thing\nexcept {handler}:\n    pass\n"
    for service in ("a", "b"):
        (tmp_path / "services" / service).mkdir(parents=True)
        (tmp_path / "services" / service / "wrapper.py").write_text(body, encoding="utf-8")
    checked = []
    monkeypatch.setattr(conftest, "REPO", tmp_path)
    monkeypatch.setattr(conftest, "_check_unstubbed_roots", checked.append)
    conftest._upstream_surface()
    assert not any("foo_missing_pkg" in c for c in checked), checked


def test_loading_a_wrapper_inside_a_test_leaves_recording_on():
    """A wrapper fixture that loads during a test's setup turns recording off for
    the import only, so a stub touched by a fixture set up after it is still
    recorded."""
    import sys
    name = "atl_egress_wrapper"
    saved, saved_mod = conftest._RECORDING[0], sys.modules.get(name)
    try:
        conftest._RECORDING[0] = True
        conftest.load_wrapper("egress")
        assert conftest._RECORDING[0] is True, "loading a wrapper left recording off"
    finally:
        conftest._RECORDING[0] = saved
        if saved_mod is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = saved_mod


_GOOD = {"hop": "egress", "verdict": "deny", "decision": "d", "reason": "r", "message": "m"}


@pytest.mark.parametrize("change, said", [
    ({}, []), ({"hop": "layers"}, ["hop is 'layers'"]), ({"verdict": "allow"}, ["verdict is 'allow' and the request was refused"]),
    ({"decision": ""}, ["decision is ''"]), ({"reason": None}, ["reason is None"]), ({"message": " "}, ["message is ' '"])])
def test_a_record_missing_what_a_reader_needs_is_named(change, said):
    assert conftest.record_problems("egress", dict(_GOOD, **change), False) == said


def test_a_record_that_denies_a_request_sent_on_is_named():
    assert conftest.record_problems("egress", _GOOD, True) == ["verdict is 'deny' and the request was sent on"]


@pytest.mark.parametrize("status, body, said", [
    (400, {"error": "e"}, 0), (400, {"error": ""}, 1), (200, {"error": "e"}, 1),
    (200, {"outcome": "denied", "request_id": "1", "hops": [{"hop": "permissions", "verdict": "allow"}]}, 1),
    (200, {"outcome": "denied", "request_id": "1", "hops": [dict(_GOOD, hop="permissions")]}, 0),
    (200, {"outcome": "denied", "hops": [dict(_GOOD, hop="permissions")]}, 1),
    (200, {"outcome": "denied", "request_id": "1", "hops": []}, 1),
    (200, {"outcome": "failed", "request_id": "1", "hops": [dict(_GOOD, hop="permissions")]}, 1),
    (200, {"outcome": "answered", "request_id": "1", "hops": [{"hop": "permissions", "verdict": ""}]}, 1),
    (200, {"outcome": "answered", "request_id": "1", "hops": [{"hop": "layers", "verdict": "deny"}]}, 1),
    (200, {"outcome": "answered", "request_id": "1", "hops": [
        {"hop": "permissions", "verdict": "allow"}, dict(_GOOD, hop="permissions", stage="model_action")]}, 1),
    (200, {"outcome": "answered", "hops": [{"hop": "egress", "verdict": "allow"}]}, 1),
    (200, {"outcome": "answered", "request_id": "1"}, 1), (200, {"outcome": "answered", "request_id": "1", "hops": []}, 1),
    (502, {"request_id": "1", "hops": [{"hop": "egress", "verdict": "allow"}]}, 1),
    (200, {"error": "e", "request_id": "1", "hops": [{"hop": "egress", "verdict": "allow"}]}, 1),
    (502, {"error": "e", "request_id": "1", "hops": [{"hop": "egress", "verdict": "allow"}]}, 0),
    (200, {"outcome": "answered", "request_id": "1", "hops": [
        {"hop": "permissions", "stage": "model_action", "verdict": "not_judged"}]}, 0)])
def test_a_reply_a_reader_could_not_use_is_named(status, body, said):
    problems = conftest.reply_problems("permissions", status, body)
    assert len(problems) == said, problems


def test_a_broken_record_fails_the_test_that_produced_it():
    saved, touched = list(conftest._BROKEN_RECORDS), list(conftest._TOUCHES)
    hook = conftest.pytest_runtest_call(None)
    next(hook)
    conftest._BROKEN_RECORDS.append("egress: reason is ''")
    with pytest.raises(AssertionError, match="a reader could not use: egress: reason is ''"):
        hook.send(None)
    conftest._BROKEN_RECORDS[:], conftest._TOUCHES[:] = saved, touched
    conftest._RECORDING[0] = True


def test_every_gate_s_decisions_and_replies_are_read(egress):
    """A decision and a reply that break the rules are recorded, so the checks are in place."""
    saved = list(conftest._BROKEN_RECORDS)
    try:
        for service in ("permissions", "tool-integrity", "layers", "egress"):
            module = conftest.load_wrapper(service)
            assert module.decide.__wrapped__ and module.Handler._send.__wrapped__, service
        fake = conftest._checked(__import__("types").SimpleNamespace(
            HOP="egress", decide=lambda envelope: ({}, True), Handler=__import__("types").SimpleNamespace(_send=lambda *a: None)))
        conftest._BROKEN_RECORDS.clear()
        fake.decide({})
        assert len(conftest._BROKEN_RECORDS) == 5
        fake.Handler._send(None, 200, {"error": ""})
        assert len(conftest._BROKEN_RECORDS) == 6
    finally:
        conftest._BROKEN_RECORDS[:] = saved
