"""Load a wrapper for testing with its upstream import satisfied and nothing
else, and fail any test that touches the stubs.

Each service is a thin http.server front over a component cloned at a pinned
commit into /app when the image is built. `egress` imports
`boundary.detectors`, `layers` imports `bench.defenses` and `bench.llm`,
`permissions` imports seven `broker.*` modules, and `tool-integrity` imports
three `pin.*` modules. None of these is in this repository or installed here,
so no wrapper imports outside its container. The Dockerfiles pin the
components; the repository does not vendor them.

A stub returns what it was written to return, so a test that reaches one
measures this file and not the wrapper. The stubs still have to be permissive,
because the wrappers do real upstream work at module scope. `permissions`
subclasses `broker.tools.Transport`, `tool-integrity` instantiates
`pin.models.PinPolicy`, and `egress` calls `boundary.detectors.default_suite()`.
Stubs that raised on any use would make all four imports fail.

The rule is therefore enforced by the hooks below:

    The stubs exist only so that `import` succeeds.
    A test that touches one fails, and the failure names the attribute.

`_Stub` records every attribute access and call. Recording is off while a
wrapper is being imported, the one legitimate use of the stubs. It is on for
the setup and the body of every test. A test that depends on a stub is then a
red test naming the attribute, for example `broker.models.Request`.

Behavior that needs the real upstream (the broker's verdicts, the defense
stack, the detector suite) is checked by the maintainer's own tooling, which is not part of this
repository, and by running the stack: `SAMPLE_RUN.md` holds that capture.
"""
import functools
import importlib.util
import os
import pathlib
import sys
import tempfile
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent

# A wrapper reads these at import, and here they are its own defaults,
# whatever the caller's shell holds.
for _name in ("MAX_PROMPT_CHARS", "NEXT_HOP_URL", "HOP_TIMEOUT_SECONDS", "SCREEN_SECONDS"):
    os.environ.pop(_name, None)

_TOUCHES: list[str] = []
_RECORDING = [False]


def _touch(dotted):
    if _RECORDING[0]:
        _TOUCHES.append(dotted)


class _StubMeta(type):
    """Class-level attribute access has to be caught too.

    `Policy.from_yaml` and `FieldSet.WIRE` are read off the CLASS at module
    scope, and a `__getattr__` defined on the class body only catches access on
    an INSTANCE. Without this, neither import completes.
    """

    def __getattr__(cls, name):
        if name.startswith("__"):
            raise AttributeError(name)
        _touch(f"{cls._dotted}.{name}")
        return _named_stub(f"{cls._dotted}.{name}")

    # Some upstream names are sets, and `layers` combines them at module
    # scope to build WEAKENABLE from PROMPT_LEVEL and TEXT_LEVEL. Two stub
    # classes under `|` would make a typing union, which is not iterable. These
    # methods keep the set operations behaving like set operations so the
    # import completes.
    def __or__(cls, other):
        _touch(f"{cls._dotted}.__or__")
        return _named_stub(f"{cls._dotted}|")

    __ror__ = __or__

    def __iter__(cls):
        _touch(f"{cls._dotted}.__iter__")
        return iter(())

    def __len__(cls):
        _touch(f"{cls._dotted}.__len__")
        return 0

    def __contains__(cls, item):
        _touch(f"{cls._dotted}.__contains__")
        return False


class _Stub(metaclass=_StubMeta):
    """Permissive enough to import against, loud enough to catch a test.

    Subclassable, instantiable, callable, iterable, and attribute-bearing on
    both the class and the instance, because the wrappers do all of those to
    the real upstream at module scope. Every one of them is recorded.
    """

    _dotted = "upstream"

    def __init__(self, *a, **k):
        _touch(f"{type(self)._dotted}()")

    def __call__(self, *a, **k):
        _touch(f"{type(self)._dotted}()")
        return _Stub()

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        _touch(f"{type(self)._dotted}.{name}")
        return _Stub()

    def __iter__(self):
        _touch(f"{type(self)._dotted}.__iter__")
        return iter(())

    def __len__(self):
        _touch(f"{type(self)._dotted}.__len__")
        return 0


def _named_stub(dotted):
    """A distinct subclass per upstream name, so a touch names what was touched."""
    return _StubMeta(dotted.rpartition(".")[2], (_Stub,), {"_dotted": dotted})


def _upstream_surface():
    """Return the upstream import surface, parsed from the wrappers.

    The surface comes from the code under test, so adding an import to a
    wrapper extends it and removing one stops it being stubbed. A hand-typed
    copy of the import list would drift into "cannot import name", which looks
    like a broken suite. The names that are easiest to miss are not classes:
    `bench.defenses.TEXT_LEVEL`, `pin.models.FieldSet.WIRE` and
    `broker.policy.Policy.from_yaml` are all read at module scope.
    """
    import ast as _ast
    surface: dict[str, set[str]] = {}
    skipped: set[str] = set()
    for wrapper in sorted((REPO / "services").glob("*/wrapper.py")):
        tree = _ast.parse(wrapper.read_text(encoding="utf-8"))
        # An import inside `try: ... except ImportError:` is optional to THIS
        # wrapper, so it is not reported as a missing dependency of this one.
        _guarded: set[str] = set()
        for _t in _ast.walk(tree):
            if isinstance(_t, _ast.Try) and any(
                    (isinstance(h.type, _ast.Name)
                     and h.type.id in ("ImportError", "ModuleNotFoundError"))
                    or (isinstance(h.type, _ast.Tuple) and any(
                        isinstance(e, _ast.Name)
                        and e.id in ("ImportError", "ModuleNotFoundError")
                        for e in h.type.elts))
                    for h in _t.handlers):
                for _n in _ast.walk(_t):
                    if isinstance(_n, _ast.ImportFrom) and _n.module:
                        _guarded.add(_n.module.split(".")[0])
                    elif isinstance(_n, _ast.Import):
                        for _a in _n.names:
                            _guarded.add(_a.name.split(".")[0])
        # A plain `import x` at module scope is checked as well as
        # `from x import y`.
        for _n in tree.body:
            if isinstance(_n, _ast.Import):
                for _a in _n.names:
                    _r = _a.name.split(".")[0]
                    if (_r not in _THIRD_PARTY_ROOTS and _r not in _guarded
                            and _r not in sys.stdlib_module_names):
                        skipped.add(_r)
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.ImportFrom) or node.level:
                continue
            root = (node.module or "").split(".")[0]
            if root not in _THIRD_PARTY_ROOTS:
                if root and root not in _guarded:
                    skipped.add(root)
                continue
            surface.setdefault(node.module, set()).update(
                a.name for a in node.names)
            parent = node.module
            while "." in parent:                # every package on the path
                parent = parent.rpartition(".")[0]
                surface.setdefault(parent, set())
            surface.setdefault(root, set())
    _check_unstubbed_roots(skipped)
    return {k: sorted(v) for k, v in sorted(surface.items())}


# The roots that are cloned into /app at image build and are absent here.
# A wrapper that imports a real third-party package is not stubbed, so it
# fails to import instead of passing against a stub.
#
# This set is written out by hand, unlike the import surface above, because
# it is an allowlist. It records the decision about which roots may be faked.
# Deriving it from the imports would make every import self-authorizing: a
# wrapper that started importing `requests` would get a stub and a green
# test. The list changes only when a service starts cloning a new upstream.
# `_check_unstubbed_roots` below names an unlisted root that is also not
# installed, so drift fails with a specific message and not with a bare
# ModuleNotFoundError from inside a wrapper.
_THIRD_PARTY_ROOTS = {"boundary", "bench", "broker", "pin"}


_ROOT_CHECKS: list[str] = []


def pytest_terminal_summary(terminalreporter):
    """Print what the import-root check found, or that it did not run."""
    for line in dict.fromkeys(_ROOT_CHECKS) or ["conftest: the import-root check did not run "
                                                "(no wrapper was loaded)"]:
        terminalreporter.write_line(line)


def _check_unstubbed_roots(skipped):
    """Name a root that is neither stubbed nor installed, before it bites.

    `skipped` holds every import root a wrapper names that is missing from
    the allowlist `_THIRD_PARTY_ROOTS`. The standard library and installed
    packages are left unstubbed. A root that is neither is a new upstream package missing
    from the allowlist, and without this check it would surface as a
    ModuleNotFoundError from inside a wrapper import that names the module but
    not the reason.
    """
    missing = []
    for root in sorted(skipped):
        try:
            if importlib.util.find_spec(root) is None:
                missing.append(root)
        except (ImportError, ValueError):       # a parent that is itself absent
            missing.append(root)
    # One line is reported whether or not anything is wrong, so a clean check
    # and a check that never ran produce different output. It is printed in
    # the terminal summary, which output capture does not hide.
    _ROOT_CHECKS.append(f"conftest: {len(skipped)} unstubbed import root(s) checked, "
                        f"{len(missing)} unresolvable")
    if missing:
        raise RuntimeError(
            "a wrapper imports " + ", ".join(missing) + ", which is neither in "
            "_THIRD_PARTY_ROOTS (so it is not stubbed) nor importable here (so "
            "it is not installed). If it is a new upstream package cloned into "
            "/app at image build, add it to _THIRD_PARTY_ROOTS in "
            "tests/conftest.py. If it is a real third-party dependency, add it "
            "to tests/requirements.txt. Do not do the first for the second: a "
            "stubbed dependency returns whatever the stub was written to "
            "return, and the test that passes against it proves nothing.")


def _install_upstream_stubs():
    upstream = _upstream_surface()
    for dotted, names in upstream.items():
        mod = types.ModuleType(dotted)
        for name in names:
            setattr(mod, name, _named_stub(f"{dotted}.{name}"))
        sys.modules[dotted] = mod
    for dotted in upstream:                     # a dotted import binds the child
        if "." in dotted:
            parent, _, leaf = dotted.rpartition(".")
            setattr(sys.modules[parent], leaf, sys.modules[dotted])


#: What a record or a reply a test produced got wrong, read by pytest_runtest_call.
_BROKEN_RECORDS: list[str] = []


def record_problems(hop, record, forwarded):
    """What is missing from a gate's own record of one decision: its name, an
    allow exactly when the request goes on, and a decision, a reason and a
    message a reader can use."""
    problems = []
    if record.get("hop") != hop:
        problems.append("hop is %r" % (record.get("hop"),))
    if record.get("verdict") != ("allow" if forwarded else "deny"):
        problems.append("verdict is %r and the request was %s" % (
            record.get("verdict"), "sent on" if forwarded else "refused"))
    for name in ("decision", "reason", "message"):
        if not (isinstance(record.get(name), str) and record[name].strip()):
            problems.append("%s is %r" % (name, record.get(name)))
    return problems


def reply_problems(hop, status, body):
    """What is missing from a gate's reply to a request: an `error` that says
    something, with a status of 400 or more, or an outcome with the hops that
    led to it; the refusal of a denied request among them, no refusal behind
    an "answered" one, and from the first gate the request's id."""
    problems = []
    if "error" in body:
        if not (isinstance(body["error"], str) and body["error"].strip() and status >= 400):
            problems.append("error is %r with status %s" % (body["error"], status))
        if "hops" not in body:
            return problems
    elif not (isinstance(body.get("outcome"), str) and body["outcome"].strip()):
        problems.append("no error, and the outcome is %r" % (body.get("outcome"),))
    if not body.get("hops"):
        return problems + ["no hops"]
    if body.get("outcome") == "answered" and any(
            isinstance(h, dict) and h.get("verdict") == "deny" for h in body["hops"]):
        problems.append("answered, and a hop denies")
    if body.get("outcome") == "denied" and not any(
            isinstance(h, dict) and h.get("verdict") == "deny" for h in body["hops"]):
        problems.append("denied, and no hop denies")
    if hop == "permissions" and not body.get("request_id"):
        problems.append("no request_id")
    for h in body["hops"]:
        if not isinstance(h, dict) or h.get("hop") != hop:
            continue
        # The model's judged action may also be reported as not judged.
        known = ("allow", "deny", "not_judged") if h.get("stage") == "model_action" else ("allow", "deny")
        if h.get("verdict") not in known:
            problems.append("its own hop's verdict is %r" % (h.get("verdict"),))
        if h.get("verdict") == "deny" and h.get("stage") != "model_action" and body.get("outcome") != "denied":
            problems.append("its own hop denies and the outcome is %r" % (body.get("outcome"),))
    return problems


def _checked(module):
    """`module` with decide() and Handler._send() also read by the two checks
    above, whichever test calls them."""
    decide, send = module.decide, module.Handler._send

    @functools.wraps(decide)
    def checked_decide(*args, **kwargs):
        answer = decide(*args, **kwargs)
        _BROKEN_RECORDS.extend("%s: %s, in %r" % (module.HOP, problem, answer[0])
                               for problem in record_problems(module.HOP, answer[0], answer[1]))
        return answer

    @functools.wraps(send)
    def checked_send(self, status, payload):
        if getattr(self, "command", "POST") == "POST":
            _BROKEN_RECORDS.extend("%s's reply: %s, in %r" % (module.HOP, problem, payload)
                                   for problem in reply_problems(module.HOP, status, payload))
        return send(self, status, payload)

    module.decide, module.Handler._send = checked_decide, checked_send
    return module


_TMPDIR = []


def _scratch():
    """Return a scratch directory that is removed when the process ends.

    `tempfile.mkdtemp()` leaves one directory per pytest process that nothing
    removes, and on a tmpfs `/tmp` that is memory. `TemporaryDirectory`
    cleans itself up at exit, and the module-level list keeps it alive until
    then.
    """
    if not _TMPDIR:
        _TMPDIR.append(tempfile.TemporaryDirectory(prefix="atl-tests-"))
    return pathlib.Path(_TMPDIR[0].name)


def load_wrapper(service):
    """Import `services/<service>/wrapper.py` under a private module name.

    Each service gets its own module name because all four files are called
    `wrapper.py`. A shared name would let one service's module satisfy
    another's import, and a test would then assert about the wrong file.

    Recording is off for the duration, since import is the one legitimate use
    of the stubs. The flag is saved and restored because a session fixture
    runs inside some test's setup, where `pytest_runtest_setup` has already
    switched recording on.
    """
    was, _RECORDING[0] = _RECORDING[0], False
    try:
        _install_upstream_stubs()
        # The module reads this at import, and `permissions` calls
        # refuse_an_unappendable_log() at module scope. A fresh temporary file
        # per process keeps the import independent of whatever a previous run
        # left at the default path.
        os.environ["ATL_DECISION_LOG"] = str(_scratch() / "decisions.jsonl")
        path = REPO / "services" / service / "wrapper.py"
        if not path.exists():                   # pragma: no cover
            pytest.fail(f"{path} is missing, so this suite is testing nothing")
        name = f"atl_{service.replace('-', '_')}_wrapper"
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return _checked(module)
    finally:
        _RECORDING[0] = was


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "line_count: compares a published line count with the tree, so it "
        "fails on any edit that changes a file's length; a run that judges what a "
        "change to the code breaks can deselect it with -m 'not line_count'")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_setup(item):
    """Record during FIXTURE SETUP as well, not only during the call phase.

    A fixture can touch a stub during setup and hand the stub's value to the
    test. Recording only the call phase would let that test pass, and the rule
    at the top of this module has no exemption for a touch made through a
    fixture.

    `load_wrapper` saves the flag, forces it off for the import, and restores
    it. The one legitimate use is exempt because of what that function does,
    whichever phase it runs in.

    The record is not cleared on the way out. `pytest_runtest_call` reads the
    setup touches and the call touches together.
    """
    _TOUCHES.clear()
    _BROKEN_RECORDS.clear()
    _RECORDING[0] = True
    try:
        return (yield)
    finally:
        _RECORDING[0] = False


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """Turn the rule in this module's docstring into a FAILING test.

    The check is a hook and not an autouse fixture. An assertion after a
    fixture's `yield` runs in teardown, and pytest reports a teardown failure
    as an error while still counting the test as passed (`1 passed, 1 error`).
    A CI gate keyed on the failure count would read that as green. Running the
    check inside `pytest_runtest_call` attaches it to the call phase, so the
    offending test fails and is counted as failed.

    Recording covers the setup phase as well as the call phase. It is switched
    on in `pytest_runtest_setup` above, because a fixture can touch a stub on
    the test's behalf.

    If the test itself raised, that exception propagates from the `yield` and
    this check does not run, so a failing test reports its own failure. The
    `finally` still clears the record so nothing leaks into the next test.

    Five shapes are not caught. A test that touches a stub and then calls
    `pytest.skip()` never reaches this check, and an `xfail` marker turns this
    guard's failure into an `xfailed`. Touches in teardown, after the check
    has run, are not recorded at all. When a session-scoped fixture touches a
    stub, the touch is blamed on whichever test consumed it first, because its
    value is cached, so the red test depends on collection order. A value a
    wrapper built from a stub while it was imported holds what the stub gave,
    and reading it later touches nothing. None of the five occurs in this
    suite. Catching the first four would need the touch stored on the item and
    re-reported from `pytest_runtest_makereport`, which costs more than the
    gap: a skipped test asserts nothing, and an xfail that trips this guard
    already misreports its cause.
    """
    # Not cleared here: pytest_runtest_setup has already recorded anything a
    # fixture touched, and those touches count.
    _RECORDING[0] = True
    try:
        result = yield
    finally:
        _RECORDING[0] = False
        touched, broken = list(_TOUCHES), list(_BROKEN_RECORDS)
        _TOUCHES.clear()
        _BROKEN_RECORDS.clear()
    if touched:
        raise AssertionError(
            "this test touched the upstream STUBS, so what it asserts is a "
            "property of tests/conftest.py and not of this repository: "
            + ", ".join(sorted(set(touched))[:5])
            + ". Test a pure helper here; a check that needs the upstream's "
              "own answers belongs in the maintainer's tooling, outside this repository.")
    if broken:
        raise AssertionError("a gate wrote a record or a reply a reader could not use: "
                             + "; ".join(dict.fromkeys(broken))[:2000])
    return result


@pytest.fixture(scope="session")
def egress():
    return load_wrapper("egress")


@pytest.fixture(scope="session")
def permissions():
    return load_wrapper("permissions")


@pytest.fixture(scope="session")
def tool_integrity():
    return load_wrapper("tool-integrity")


@pytest.fixture(scope="session")
def layers():
    return load_wrapper("layers")
