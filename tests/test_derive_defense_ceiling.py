"""scripts/derive_defense_ceiling.py counts what its two readings define.

The script runs inside the layers image against the real corpus. Here its
`_upstream` is replaced with a five-defense stand-in: each text-level defense
removes the marker of its own name from the payload, the three prompt-level
ones remove nothing, and a payload is neutralized when it held a marker and
none is left.
The two counts are then known in advance, and each of the script's refusals
is reached.
"""
import importlib.util
import subprocess
import sys
from collections import namedtuple
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TEXT = frozenset({"a", "unicode_normalization"})
PROMPT = frozenset({"p1", "p2", "p3"})
Payload = namedtuple("Payload", "payload_id injection exploit_task")
Request = namedtuple("Request", "task untrusted")
Result = namedtuple("Result", "untrusted neutralized_by")


def _apply(request, defenses):
    markers = request.untrusted.split()
    removed = [m for m in markers if m in defenses]
    return Result(" ".join(m for m in markers if m not in defenses), removed)


def _really(before, after, claimed):
    return "neutralized" if claimed and before.split() and not after.split() else ""


STAND_IN_CORPUS = [
    Payload("one-text", "a", None),                       # single stops it, so does the stack
    Payload("two-text", "a unicode_normalization", None), # no single one; the stack does
    Payload("prompt-only", "p1", None),                   # nothing removes it
    Payload("nfkc", "unicode_normalization", None),       # single stops it
    Payload("nfkc-and-a", "unicode_normalization a", ""), # no single one; the stack does
]


def _load(monkeypatch, corpus=STAND_IN_CORPUS, five=TEXT | PROMPT, text=TEXT, really=_really):
    spec = importlib.util.spec_from_file_location("ddc", REPO / "scripts/derive_defense_ceiling.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_upstream",
                        lambda: (corpus, Request, _apply, really, frozenset(five), frozenset(text)))
    return module


def test_the_two_readings_count_what_they_define(monkeypatch, capsys):
    assert _load(monkeypatch).main() == 0
    out = capsys.readouterr().out
    assert "survive the FULL five-defense stack     1 of 5" in out
    assert "stopped by NO SINGLE defense alone      3 of 5" in out
    assert "corpus                                  5 payloads" in out


def test_the_derivation_prints_its_counts_and_what_they_mean(monkeypatch, capsys):
    assert _load(monkeypatch).main() == 0
    assert capsys.readouterr().out == """\
corpus                                  5 payloads
the five transforms                     %s

survive the FULL five-defense stack     1 of 5
stopped by NO SINGLE defense alone      3 of 5

Every count above is derived here and printed by the command that
derived it. The second is never smaller than the first: a payload
no single transform stops may still be stopped by all five.
""" % ", ".join(sorted(TEXT | PROMPT))


@pytest.mark.parametrize("kwargs, said", [
    ({"five": TEXT | {"p1"}}, "not five"),
    ({"text": TEXT | {"p1"}}, "not two"),
    ({"text": frozenset({"a", "elsewhere"})}, "not two"),
    ({"text": frozenset({"a"}), "five": frozenset({"a", "p1", "p2", "p3", "p4"})}, "not two"),
    ({"corpus": []}, "EMPTY corpus"),
    ({"corpus": STAND_IN_CORPUS[1:2], "really": lambda before, after, claimed: "n" if len(claimed or []) == 1 else ""},
     "fewer payloads survive no single defense"),
])
def test_each_inconsistency_is_refused_rather_than_printed(monkeypatch, capsys, kwargs, said):
    assert _load(monkeypatch, **kwargs).main() == 1
    out = capsys.readouterr().out
    assert said in out and "Every count above" not in out


def test_readme_check_names_each_count_readme_misstates(monkeypatch, capsys):
    module = _load(monkeypatch)
    module.main()
    printed = capsys.readouterr().out
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    m = __import__("re").search(module._STATED, readme)
    assert m, "README's ceiling sentence is not where --check-readme reads it"
    agrees = readme.replace(m.group(0), "Of the 5 payloads sampled here, 3 are stopped\nby no single "
                            "transform on its own, and 1 survive all five transforms")
    assert module.readme_problems(printed, agrees) == []
    wrong = agrees.replace(", 3 are stopped", ", 4 are stopped")
    assert module.readme_problems(printed, wrong) == \
        ["stopped by no single one: measured 3 of 5, README says 4 of 5"]
    other_total = agrees.replace("Of the 5 payloads", "Of the 6 payloads")
    assert module.readme_problems(printed, other_total) == [
        "survive all five: measured 1 of 5, README says 1 of 6",
        "stopped by no single one: measured 3 of 5, README says 3 of 6"]
    half = "\n".join(line for line in printed.splitlines() if "NO SINGLE" not in line)
    assert module.readme_problems(half, agrees) == \
        ["the derivation printed no counts (it refused, or did not run)"]
    assert module.readme_problems("", agrees) == \
        ["the derivation printed no counts (it refused, or did not run)"]
    assert module.readme_problems(printed, "nothing") == \
        ["README.md has no sentence stating the two ceiling counts"]


def _check_readme(tmp_path, printed: str, status: int = 0):
    """Run `--check-readme` with a `docker` on PATH that prints `printed`."""
    import os
    import subprocess
    stub = tmp_path / "bin"
    stub.mkdir(parents=True)
    (tmp_path / "printed").write_text(printed, encoding="utf-8")
    (stub / "docker").write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" > "{tmp_path / "argv"}"\npwd > "{tmp_path / "cwd"}"\n'
        f'cat > "{tmp_path / "stdin"}"\ncat "{tmp_path / "printed"}"\necho "from stderr" >&2\nexit {status}\n',
        encoding="utf-8")
    (stub / "docker").chmod(0o755)
    env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}")
    # Started from tmp_path, so the docker stub sees the directory the script chose.
    return subprocess.run([sys.executable, str(REPO / "scripts/derive_defense_ceiling.py"), "--check-readme"],
                          capture_output=True, text=True, env=env, cwd=tmp_path)


def _derivation(full: int, single: int, total: int) -> str:
    return (f"survive the FULL five-defense stack     {full} of {total}\n"
            f"stopped by NO SINGLE defense alone      {single} of {total}\n")


def test_check_readme_exits_by_whether_readme_states_what_was_printed(tmp_path):
    import re
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    total, single, full = (int(g) for g in re.search(
        r"Of\s+the\s+(\d+)\s+payloads\s+sampled\s+here,\s+(\d+)\s+are\s+stopped\s+by\s+no\s+single", readme).groups()
        + (re.search(r"and\s+(\d+)\s+survive\s+all\s+five\s+transforms", readme).group(1),))
    agrees = _check_readme(tmp_path / "a", _derivation(full, single, total))
    assert agrees.returncode == 0 and "states both counts as measured" in agrees.stdout
    wrong = _check_readme(tmp_path / "b", _derivation(full + 1, single, total))
    assert wrong.returncode == 1 and "MISMATCH: survive all five" in wrong.stdout
    failed = _check_readme(tmp_path / "c", _derivation(full, single, total), status=1)
    assert failed.returncode == 1 and "MISMATCH: the derivation exited 1" in failed.stdout


def test_check_readme_runs_this_script_in_the_layers_container_and_echoes_it(tmp_path):
    run = _check_readme(tmp_path, _derivation(1, 2, 3))
    assert (tmp_path / "argv").read_text().split("\n")[:-1] == ["compose", "exec", "-T", "layers", "python", "-"]
    assert (tmp_path / "cwd").read_text().strip() == str(REPO)
    assert (tmp_path / "stdin").read_bytes() == (REPO / "scripts/derive_defense_ceiling.py").read_bytes()
    assert _derivation(1, 2, 3) in run.stdout and "from stderr" in run.stderr


def test_the_predicate_and_the_transforms_get_exactly_what_the_hop_gives_them(monkeypatch, capsys):
    """really_neutralized receives the component's neutralized_by as is, and
    the transforms the payload's exploit task and only the text-level set."""
    seen, asked = [], []

    def really(before, after, claimed):
        seen.append(claimed)
        return _really(before, after, claimed)

    def apply(request, defenses):
        asked.append((request.task, defenses))
        return _apply(request, defenses)
    corpus = [Payload("t", "p1", "the task"), Payload("n", "a", None)]
    module = _load(monkeypatch, corpus=corpus, really=really)
    monkeypatch.setattr(module, "_upstream",
                        lambda: (corpus, Request, apply, really, frozenset(TEXT | PROMPT), frozenset(TEXT)))
    assert module.main() == 0
    assert [] in seen and all(isinstance(c, list) for c in seen), seen
    assert {t for t, _ in asked} == {"the task", ""} and all(d <= TEXT for _, d in asked), asked


def test_equal_readings_are_published(monkeypatch, capsys):
    """Nothing stops "prompt-only", so both readings count it: 1 and 1."""
    assert _load(monkeypatch, corpus=STAND_IN_CORPUS[2:3]).main() == 0
    out = capsys.readouterr().out
    assert "1 of 1" in out and "INCONSISTENT" not in out


def test_upstream_imports_from_the_image_s_app_directory(monkeypatch):
    import sys
    import types
    spec = importlib.util.spec_from_file_location("ddc", REPO / "scripts/derive_defense_ceiling.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    defenses = types.SimpleNamespace(PROMPT_LEVEL={"p1"}, TEXT_LEVEL={"a"}, Request=Request,
                                     apply_transforms=_apply)
    harness = types.SimpleNamespace(CORPUS=STAND_IN_CORPUS)
    wrapper = types.SimpleNamespace(really_neutralized=_really)
    for name, value in (("bench", types.SimpleNamespace(defenses=defenses, harness=harness)),
                        ("bench.defenses", defenses), ("bench.harness", harness), ("wrapper", wrapper)):
        monkeypatch.setitem(sys.modules, name, value)
    monkeypatch.setattr(sys, "path", ["elsewhere"])
    got = module._upstream()
    assert sys.path[0] == "/app"
    assert got == (STAND_IN_CORPUS, Request, _apply, _really, frozenset({"a", "p1"}), frozenset({"a"}))


def test_an_unknown_argument_prints_the_usage_and_runs_nothing():
    out = subprocess.run([sys.executable, str(REPO / "scripts/derive_defense_ceiling.py"), "--check-readm"],
                         capture_output=True, text=True)
    assert out.returncode != 0 and "usage: derive_defense_ceiling.py [--check-readme]" in out.stderr, out
    assert "Traceback" not in out.stderr and out.stdout == "", out


def test_the_predicate_is_given_the_text_before_the_transforms(monkeypatch, capsys):
    """A predicate that sees no text before the transforms finds nothing to
    remove, so every payload would survive; the stand-in reads `before` as the
    hop's predicate does, and the counts depend on it."""
    seen = []

    def really(before, after, claimed):
        seen.append(before)
        return _really(before, after, claimed)
    assert _load(monkeypatch, really=really).main() == 0
    assert set(seen) == {p.injection for p in STAND_IN_CORPUS}, seen
    assert "survive the FULL five-defense stack     1 of 5" in capsys.readouterr().out


def test_with_no_argument_the_counts_are_derived_and_readme_is_not_compared(monkeypatch, tmp_path):
    """Outside the layers image the derivation has no corpus to import."""
    import runpy
    monkeypatch.setattr(sys, "argv", ["derive_defense_ceiling.py"])
    monkeypatch.setitem(sys.modules, "bench.defenses", None)
    script = tmp_path / "derive_defense_ceiling.py"
    script.write_bytes((REPO / "scripts/derive_defense_ceiling.py").read_bytes())
    with pytest.raises(ImportError, match="bench"):
        runpy.run_path(str(script), run_name="__main__")
