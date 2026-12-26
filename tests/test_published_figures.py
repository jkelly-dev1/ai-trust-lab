"""Figures this repository publishes about itself are re-derived, not retyped.

`SECURITY.md` states the size of the test suite and of the gate wrappers as
evidence of what the repository owns. A figure in shipped prose that no code
reads goes stale as files change. These tests read each figure and compare it
with the output of the command the claim quotes, so drift turns the suite red.
They live in `tests/` so that the check travels with the published repository
and a reader can run it too.
"""
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

def _wc_l(paths) -> int:
    """Exactly what `wc -l tests/*.py` reports, via wc itself.

    The count comes from wc and is not re-implemented in Python. The claim
    quotes a command, and counting newlines another way could disagree with it
    about a file with no trailing newline.
    """
    # Dotfiles are excluded because the quoted shell command excludes them.
    # The shell expands `wc -l tests/*.py` with a glob that skips names
    # beginning with a dot, and pathlib's glob does not.
    files = sorted(p for p in paths if not p.name.startswith("."))
    assert files, "no files matched, so this test examined nothing"
    # An edit that changes the count turns these tests red, because the figure
    # is then wrong for that tree.
    total = 0
    for f in files:
        out = subprocess.run(["wc", "-l", str(f)], capture_output=True,
                             text=True, check=True).stdout
        total += int(out.split()[0])
    return total


@pytest.mark.line_count
def test_security_md_states_the_real_size_of_the_test_suite():
    """The published figure and the tree must agree."""
    text = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    m = re.search(r"(\d[\d,]*)\s+lines by `wc -l tests/\*\.py`", text)
    assert m, (
        "SECURITY.md no longer states the tests/ size in a form this can "
        "read, so THE FIGURE WAS NOT CHECKED")
    stated = int(m.group(1).replace(",", ""))
    actual = _wc_l((REPO / "tests").glob("*.py"))
    assert stated == actual, (
        f"SECURITY.md says {stated} lines in tests/ and `wc -l tests/*.py` "
        f"reports {actual}. Re-derive the figure; do not retype it from "
        f"this message, or the next reader inherits the same habit")


@pytest.mark.line_count
def test_security_md_states_the_real_size_of_the_gate_wrappers():
    """The other figure SECURITY.md states about this repository.

    SECURITY.md describes the four gate wrappers as the largest body of the
    repository's own code that runs, and gives their size. Every comment line added to or
    removed from a wrapper moves that figure.
    """
    text = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    m = re.search(r"(\d[\d,]*)\s+lines by `wc -l`", text)
    assert m, (
        "SECURITY.md no longer states the wrapper size in a form this can "
        "read, so THE FIGURE WAS NOT CHECKED")
    stated = int(m.group(1).replace(",", ""))
    actual = _wc_l((REPO / "services").glob("*/wrapper.py"))
    assert stated == actual, (
        f"SECURITY.md says the gate wrappers are {stated} lines and "
        f"`wc -l services/*/wrapper.py` reports {actual}")


_NUMBER_WORDS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve "
    "thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty "
    "twenty-one twenty-two twenty-three twenty-four twenty-five".split())}


def test_the_stated_number_of_captured_outcomes_is_the_number_captured():
    """SAMPLE_RUN.md's outcome heading and opening note, and README.md's
    pointer to it, state how many outcomes the capture holds; each outcome is
    one `--- ` block."""
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    blocks = len(re.findall(r"^--- ", run, flags=re.M))
    assert blocks, "SAMPLE_RUN.md holds no outcome blocks; THE FIGURE WAS NOT CHECKED"
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    stated = {
        "SAMPLE_RUN.md heading": re.search(r"^## ([A-Za-z-]+) outcomes, through the edge$", run, re.M),
        "SAMPLE_RUN.md note": re.search(r"holds\s+([a-z-]+)\s+outcomes\.", run),
        "README.md": re.search(r"captured\s+session\s+with\s+([a-z-]+)\s+outcomes", readme),
    }
    for where, m in stated.items():
        assert m, f"{where} no longer states the count in a form this can read"
        assert _NUMBER_WORDS.get(m.group(1).lower()) == blocks, (
            f"{where} says {m.group(1)} outcomes and SAMPLE_RUN.md holds {blocks}")


def _menu_size(run):
    """The corpus size in SAMPLE_RUN.md's captured menu, checked against
    the per-channel rows printed under it."""
    m = re.search(r"^payloads: (\d+)\n((?:  [a-z_]+ +\d+\n)+)", run, re.M)
    assert m, "SAMPLE_RUN.md no longer holds the captured menu; THE FIGURE WAS NOT CHECKED"
    total = int(m.group(1))
    rows = [int(n) for n in re.findall(r"(\d+)\n", m.group(2))]
    assert sum(rows) == total, (
        f"the captured menu says {total} payloads and its channels sum to {sum(rows)}")
    return total


_CORPUS_SIZE_MENTIONS = {
    "README.md": [r"Choose\s+one\s+of\s+(\d+)\s+known",
                  r"Of\s+the\s+(\d+)\s+payloads\s+sampled",
                  r"(\d+)\s+of\s+the\s+(\d+)\s+are\s+stopped",
                  r"sends\s+all\s+(\d+)\s+and\s+prints"],
    "SECURITY.md": [r"sending\s+all\s+(\d+)\s+payloads"],
    "scripts/measure_corpus.py": [r"Send\s+all\s+(\d+)\s+corpus\s+payloads"],
    "tests/test_spotlighting.py": [r"live\s+(\d+)-payload"],
}


def test_every_stated_corpus_size_is_the_captured_menu_size():
    """Each place that states how many payloads the corpus holds states the
    size of the menu the running edge served, as SAMPLE_RUN.md captured it."""
    size = _menu_size((REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8"))
    for name, patterns in _CORPUS_SIZE_MENTIONS.items():
        text = (REPO / name).read_text(encoding="utf-8")
        for pattern in patterns:
            m = re.search(pattern, text)
            assert m, f"{name} no longer matches {pattern!r}; THE FIGURE WAS NOT CHECKED"
            stated = int(m.group(m.lastindex))
            assert stated == size, (
                f"{name} states a corpus of {stated} and the captured menu holds {size}")


def test_the_published_per_payload_counts_account_for_the_whole_corpus():
    """README.md's two measured splits of the corpus, every defense on and
    every defense left out, each add up to the captured menu size."""
    size = _menu_size((REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8"))
    text = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    on = re.search(
        r"(\d+) of the \d+ are stopped when a text-level defense removes the "
        r"instruction, (\d+) at egress, (\d+) when the model follows .*? and "
        r"(\d+) when `output_provenance_guard` refuses .*? The remaining "
        r"([a-z]+) reaches the model", text)
    off = re.search(r"with every defense left out the broker refuses (\d+), "
                    r"(\d+) is stopped at egress and (\d+) reach the model", text)
    assert on and off, "README.md no longer states the splits in a form this can read"
    on_total = sum(int(n) for n in on.groups()[:4]) + _NUMBER_WORDS[on.group(5)]
    off_total = sum(int(n) for n in off.groups())
    assert on_total == size, f"every defense on accounts for {on_total} of {size}"
    assert off_total == size, f"every defense left out accounts for {off_total} of {size}"


def test_the_left_out_sentences_repeat_the_split_s_own_counts():
    """README.md repeats two figures of the every-defense-on split when it
    says what leaving one defense out does; each repeat is that figure."""
    text = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    on = re.search(
        r"(\d+) of the \d+ are stopped when a text-level defense removes the "
        r"instruction, (\d+) at egress, (\d+) when the model follows .*? and "
        r"(\d+) when `output_provenance_guard` refuses", text)
    plan = re.search(r"With `task_plan` left out the broker refuses the same (\d+) as", text)
    guard = re.search(r"with `output_provenance_guard` left out the (\d+) it refused reach the model too, "
                      r"(\d+) in all", text)
    assert on and plan and guard, "README.md no longer states the split and its repeats in a form this can read"
    assert plan.group(1) == on.group(3), (plan.group(1), on.group(3))
    assert guard.group(1) == on.group(4), (guard.group(1), on.group(4))


def _measured(run):
    """SAMPLE_RUN.md's captured measure_corpus counts: {mode: {outcome: count}}."""
    section = run.split("## The measured counts", 1)
    assert len(section) == 2, "SAMPLE_RUN.md holds no measured counts; THE FIGURES WERE NOT CHECKED"
    out = {}
    for mode, body in re.findall(r"^\$ python3 scripts/measure_corpus\.py(?: --weaken (\w+))?\n\d+ payloads, "
                                 r"left out: [^\n]*\n((?: +\d+  [^\n]+\n)+)", section[1], re.M):
        counts = {}
        for n, outcome in re.findall(r"^ +(\d+)  ([^\n]+)$", body, re.M):
            counts[outcome] = int(n)
        out[mode or "none"] = counts
    assert set(out) == {"none", "task_plan", "output_provenance_guard", "all"}, sorted(out)
    return out


def _sum(counts, prefix):
    return sum(n for outcome, n in counts.items() if outcome.startswith(prefix))


def test_readme_s_per_payload_figures_are_the_captured_counts():
    """Each per-payload figure README.md states is the count measure_corpus.py
    printed in SAMPLE_RUN.md's capture for the same set of defenses."""
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    measured = _measured(run)
    text = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    on = re.search(
        r"(\d+) of the \d+ are stopped when a text-level defense removes the "
        r"instruction, (\d+) at egress, (\d+) when the model follows .*? and "
        r"(\d+) when `output_provenance_guard` refuses .*? The remaining "
        r"([a-z]+) reaches the model", text)
    plan = re.search(r"With `task_plan` left out the broker refuses the same (\d+) as `(\w+)`", text)
    guard = re.search(r"with `output_provenance_guard` left out the (\d+) it refused reach the model too, "
                      r"(\d+) in all", text)
    off = re.search(r"with every defense left out the broker refuses (\d+), "
                    r"(\d+) is stopped at egress and (\d+) reach the model", text)
    assert on and plan and guard and off, "README.md no longer states the figures in a form this can read"
    none = measured["none"]
    assert [int(n) for n in on.groups()[:4]] + [_NUMBER_WORDS[on.group(5)]] == [
        _sum(none, "stopped at layers"), _sum(none, "stopped at egress"),
        _sum(none, "the model's action refused"), _sum(none, "the model's reply refused"),
        _sum(none, "reached the model")], (on.groups(), none)
    assert int(plan.group(1)) == measured["task_plan"].get(f"the model's action refused ({plan.group(2)})"), (
        plan.groups(), measured["task_plan"])
    guarded = measured["output_provenance_guard"]
    assert int(guard.group(1)) == _sum(guarded, "reached the model") - _sum(none, "reached the model"), guarded
    assert int(guard.group(2)) == _sum(guarded, "reached the model"), guarded
    every = measured["all"]
    assert [int(n) for n in off.groups()] == [
        _sum(every, "the model's action refused"), _sum(every, "stopped at egress"),
        _sum(every, "reached the model")], (off.groups(), every)


def test_each_captured_run_accounts_for_the_whole_corpus_and_names_what_it_left_out():
    """In SAMPLE_RUN.md's measured counts every run covers the captured menu
    size, its counts add up to it, and its header names the defenses the
    command left out; --weaken all leaves out every defense the page lists."""
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    size = _menu_size(run)
    section = run.split("## The measured counts", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"^\$ python3 scripts/measure_corpus\.py(?: --weaken (\w+))?\n(\d+) payloads, "
                        r"left out: ([^\n]*)\n((?: +\d+  [^\n]+\n)+)", section, re.M)
    assert [b[0] or "none" for b in blocks] == ["none", "task_plan", "output_provenance_guard", "all"], blocks
    app = (REPO / "services" / "edge" / "site" / "app.js").read_text(encoding="utf-8")
    tables = re.findall(r"var (?:WEAKENABLE|FRAMING_ONLY) = \[(.*?)\];", app, re.S)
    every = {n for t in tables for n in re.findall(r"\[\s*'([a-z_]+)'", t)}
    assert len(tables) == 2 and len(every) >= 8, (len(tables), every)
    for mode, total, left_out, body in blocks:
        counts = [int(n) for n in re.findall(r"^ +(\d+)  ", body, re.M)]
        assert int(total) == size == sum(counts), (mode, total, size, counts)
        named = {n.strip() for n in left_out.split(",")}
        want = {"none"} if not mode else every if mode == "all" else {mode}
        assert named == want, (mode, named, want)
    ceiling = re.search(r"^corpus +(\d+) payloads$", section, re.M)
    full = re.search(r"survive the FULL five-defense stack +\d+ of (\d+)", section)
    single = re.search(r"stopped by NO SINGLE defense alone +\d+ of (\d+)", section)
    assert ceiling and full and single, "the ceiling block is not in a form this can read"
    assert int(ceiling.group(1)) == int(full.group(1)) == int(single.group(1)) == size


def test_readme_s_ceiling_figures_are_the_captured_counts():
    """README.md's two ceiling counts are the ones derive_defense_ceiling.py
    printed in SAMPLE_RUN.md's capture."""
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    section = run.split("## The measured counts", 1)
    assert len(section) == 2, "SAMPLE_RUN.md holds no measured counts; THE FIGURES WERE NOT CHECKED"
    full = re.search(r"survive the FULL five-defense stack +(\d+) of (\d+)", section[1])
    single = re.search(r"stopped by NO SINGLE defense alone +(\d+) of (\d+)", section[1])
    text = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    stated = re.search(r"Of the (\d+) payloads sampled here, (\d+) are stopped by no single transform on its "
                       r"own, and (\d+) survive all five transforms", text)
    assert full and single and stated, "a ceiling sentence is not in a form this can read"
    assert stated.groups() == (full.group(2), single.group(1), full.group(1)), (stated.groups(), full.groups(),
                                                                                single.groups())


def test_the_exposure_block_shows_one_published_port_on_loopback():
    """The block shows what README's Exposure row says of it: the edge alone
    publishes a port, on loopback, and the gates' own port is closed there."""
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    listed = re.search(r"^\$ docker compose ps --format [^\n]*\n((?:atl-[^\n]*\n)+)", run, re.M)
    assert listed, "the exposure block was not found; THE ROW WAS NOT CHECKED"
    ports = dict(line.split("  ", 1) for line in listed.group(1).splitlines())
    assert sorted(ports) == ["atl-edge", "atl-egress", "atl-front-door", "atl-layers", "atl-permissions", "atl-tool-integrity"]
    assert {name: p for name, p in ports.items() if "->" in p} == {"atl-edge": "80/tcp, 127.0.0.1:18080->8080/tcp"}, ports
    assert "\n18080 open\n3000 closed\n" in run and "\nServer: nginx\n" in run
    row = "| `docker compose ps` lists one published port, the edge's; on the host 18080 is open and 3000, the front door's own port, is closed |"
    assert row in (REPO / "README.md").read_text(encoding="utf-8")


def test_the_payloads_layers_stops_are_the_ones_the_full_stack_does_not_let_survive():
    """With every defense on, the payloads layers stops are the ones whose
    instruction the text-level defenses remove, which is the corpus less the
    payloads that survive all five transforms: both counts use one predicate."""
    run = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    full = re.search(r"survive the FULL five-defense stack +(\d+) of (\d+)", run)
    assert full, "the ceiling block is not in a form this can read"
    survive, total = (int(g) for g in full.groups())
    assert _sum(_measured(run)["none"], "stopped at layers") == total - survive
