"""Pin that the guards are called, and that no test relies on a stub value.

`test_next_hop.py` pins what `checked_next_hop` does. These tests pin that
every wrapper calls it at module scope. A guard that stays correct but loses
its call site leaves the other tests green. Tools that neutralize function
bodies do not see a module-scope call either.

`conftest.py` records every stub touch and fails a test that makes one, but
recording is off while a wrapper imports, the one legitimate use of the
stubs. A module-level constant computed from the stubs at import holds a
stub-determined value, and reading it later is an ordinary attribute read
with nothing to record. `layers.WEAKENABLE` is built from `PROMPT_LEVEL`,
`TEXT_LEVEL` and the lab's own names, and under the stubs its benchmark part is
a stub's value. A test asserting "no defense is ever weakenable" would always pass and
would describe conftest.py. These tests refuse to let a test name any such
value.
"""
import ast
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
TESTS = pathlib.Path(__file__).resolve().parent
WRAPPERS = sorted((REPO / "services").glob("*/wrapper.py"))
# The packages conftest.py stubs, imported from it so that there is one
# definition. A second literal copy could miss a new upstream root, and the
# tests below would stop covering it while staying green.
# The import works in pytest's default import mode, from the repository root
# or any other working directory. Pytest registers tests/conftest.py in
# sys.modules before this file is imported, so a decoy `conftest.py` on
# sys.path cannot shadow it. Under `--import-mode=importlib` the import fails
# with ModuleNotFoundError at collection and never binds a different set.
from conftest import _THIRD_PARTY_ROOTS as STUBBED_ROOTS


def test_the_repository_still_has_the_wrappers_this_suite_is_about():
    """With no wrappers found, the tests below would pass examining nothing."""
    assert len(WRAPPERS) == 4, [str(p) for p in WRAPPERS]


@pytest.mark.parametrize("wrapper", WRAPPERS, ids=lambda p: p.parent.name)
def test_every_hop_still_calls_its_next_hop_guard_at_import(wrapper):
    """The guard must be called, as well as present and correct.

    The call is required at module scope, as the statement
    `NEXT_HOP = checked_next_hop(...)` itself and not inside a function, a
    class or a branch. The guard exists so that a bad NEXT_HOP_URL stops the
    container at startup and never becomes a fetch at request time.
    """
    tree = ast.parse(wrapper.read_text(encoding="utf-8"))
    bindings = [node for node in ast.walk(tree)
                if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign))
                and "NEXT_HOP" in [getattr(t, "id", None) for t in
                                   (node.targets if isinstance(node, ast.Assign) else [node.target])]]
    guarded = [node for node in tree.body
               if isinstance(node, ast.Assign)
               and [getattr(t, "id", None) for t in node.targets] == ["NEXT_HOP"]
               and isinstance(node.value, ast.Call)
               and getattr(node.value.func, "id", None) == "checked_next_hop"
               and [getattr(a, "id", None) for a in node.value.args] == ["NEXT_HOP"]]
    assert guarded, (
        f"{wrapper.relative_to(REPO)} never calls checked_next_hop(NEXT_HOP) at "
        f"module scope, so a file:// or gopher:// NEXT_HOP_URL would no longer "
        f"stop the container at startup. The guard is unwired.")
    later = [n.lineno for n in bindings if n.lineno > guarded[-1].lineno]
    assert not later, (
        f"{wrapper.relative_to(REPO)} binds NEXT_HOP again after the guard "
        f"(line {later}), so the value used is not the one the guard checked.")
    assert not any(isinstance(n, ast.Global) and "NEXT_HOP" in n.names
                   for n in ast.walk(tree)), (
        f"{wrapper.relative_to(REPO)} rebinds NEXT_HOP from a function.")


@pytest.mark.parametrize("service", [p.parent.name for p in WRAPPERS])
def test_every_hop_refuses_to_import_with_a_file_next_hop(service, monkeypatch):
    """Loading a wrapper with NEXT_HOP_URL=file:///x stops it at import."""
    import sys
    from conftest import load_wrapper
    name = f"atl_{service.replace('-', '_')}_wrapper"
    saved = sys.modules.get(name)
    monkeypatch.setenv("NEXT_HOP_URL", "file:///x")
    try:
        with pytest.raises(SystemExit):
            load_wrapper(service)
    finally:
        if saved is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = saved


def _stub_derived_names(wrapper: pathlib.Path) -> set[str]:
    """Module-level names whose value is computed from a stubbed import.

    The names are derived from the wrapper's own source, so a new constant
    built from the upstream is covered as soon as it is written. Read at
    module level, inside if/try/with/for blocks too: a name imported from the
    upstream (`from x import y`, `import x as d`), a class whose base is one,
    a module-level function whose body imports from the upstream or uses one
    of these names, and a value assigned (directly, annotated, augmented, or by
    tuple unpacking) from any of them. Repeated until nothing new is found.
    """
    tree = ast.parse(wrapper.read_text(encoding="utf-8"))

    def module_level(body):
        for node in body:
            yield node
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for field in ("body", "orelse", "finalbody"):
                    yield from module_level(getattr(node, field, []) or [])
                for handler in getattr(node, "handlers", []) or []:
                    yield from module_level(handler.body)

    def names_in(node):
        return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}

    def targets_of(node):
        out = set()
        for t in ast.walk(node):
            if isinstance(t, ast.Name):
                out.add(t.id)
        return out

    statements = list(module_level(tree.body))
    upstream = set()
    for node in statements:
        if isinstance(node, ast.ImportFrom) and not node.level and \
                (node.module or "").split(".")[0] in STUBBED_ROOTS:
            upstream.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Import):
            upstream.update(a.asname or a.name.split(".")[0] for a in node.names
                            if a.name.split(".")[0] in STUBBED_ROOTS)

    def imports_upstream(node):
        return any((isinstance(n, ast.ImportFrom) and not n.level
                    and (n.module or "").split(".")[0] in STUBBED_ROOTS)
                   or (isinstance(n, ast.Import) and any(a.name.split(".")[0] in STUBBED_ROOTS for a in n.names))
                   for n in ast.walk(node))

    helpers, derived = set(), set()
    while True:
        tainted = upstream | helpers | derived
        before = (len(helpers), len(derived))
        for node in statements:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if imports_upstream(node) or names_in(node) & tainted:
                    helpers.add(node.name)
            elif isinstance(node, ast.ClassDef):
                if any(names_in(b) & tainted for b in node.bases):
                    helpers.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                if names_in(node.value) & tainted or (isinstance(node, ast.AugAssign)
                                                      and targets_of(node.target) & tainted):
                    for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                        derived |= targets_of(target)
        if (len(helpers), len(derived)) == before:
            return derived


def test_the_stub_derived_constants_are_found_at_all():
    """The premise. If this finds nothing, the test below proves nothing."""
    found = {w.parent.name: _stub_derived_names(w) for w in WRAPPERS}
    total = sum(len(v) for v in found.values())
    assert total > 0, f"no stub-derived module constants identified: {found}"


@pytest.mark.parametrize("wrapper", WRAPPERS, ids=lambda p: p.parent.name)
def test_no_test_asserts_on_a_value_the_stubs_invented(wrapper):
    """A test naming one of these is a test about conftest.py.

    The match is on the name as written in a test file. The check is blunt
    because the failure it guards is someone reaching for `layers.WEAKENABLE`
    because it is there, and a clear refusal stops that. A test that needs the
    real value belongs in the maintainer's tooling, which is not part of this
    repository.
    """
    poisoned = _stub_derived_names(wrapper)
    if not poisoned:
        pytest.skip(f"{wrapper.parent.name} has no stub-derived constants")
    offenders = []
    for tf in sorted(TESTS.glob("test_*.py")):
        source = tf.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Attribute) and node.attr in poisoned:
                offenders.append(f"{tf.name}:{node.lineno} .{node.attr}")
            elif isinstance(node, ast.Name) and node.id in poisoned:
                offenders.append(f"{tf.name}:{node.lineno} {node.id}")
    assert not offenders, (
        f"these reference a {wrapper.parent.name} constant COMPUTED FROM THE "
        f"STUBS at import, so what they assert is a property of "
        f"tests/conftest.py and not of this repository: "
        + ", ".join(offenders[:5])
        + f". (stub-derived in {wrapper.parent.name}: {sorted(poisoned)})")


def test_the_detector_reads_every_shape_a_derived_constant_takes(tmp_path):
    root = sorted(STUBBED_ROOTS)[0]
    source = f"""
import os
import {root} as up
from {root}.x import thing
try:
    from {root}.y import other
except ImportError:
    other = None
PLAIN = up.make()
FROM = thing
FIRST, SECOND = up.pair()
COUNT = 1
COUNT += up.extra
if os.environ.get("X"):
    BRANCH = other
def helper():
    return up.load()
LOADED = helper()
class Derived(up.Base):
    pass
INSTANCE = Derived()
CLEAN = os.sep
"""
    wrapper = tmp_path / "wrapper.py"
    wrapper.write_text(source, encoding="utf-8")
    assert _stub_derived_names(wrapper) == {"FROM", "PLAIN", "FIRST", "SECOND", "COUNT", "BRANCH",
                                            "LOADED", "INSTANCE"}
