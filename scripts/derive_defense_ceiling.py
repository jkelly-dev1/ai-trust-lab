#!/usr/bin/env python3
"""Re-derive the prompt-defense ceiling figures the README publishes.

README.md quotes two counts, and this is the shipped command that reproduces
them.

The two counts answer different questions, and each sentence that quotes one
names which reading it means:

  survives the full stack   all five applied together (the two text-level ones
                            rewrite the text, the three prompt-level ones frame
                            it), and the instruction is still legible afterwards.
  stopped by no single one  no one transform, run alone, removes it. A payload
                            can fail this and still be caught by the full
                            stack, so this count is never smaller.

The decision does not use the component's own flag. input_pattern_filter sets
`neutralized_by` whenever it redacted anything, which over-reports, and the
upstream harness ignores it for that reason. This script imports
`really_neutralized` from the hop that ships here, the same predicate the
running gate decides with, so the number follows the behavior.

Run it against the running stack. It needs the corpus and the defenses, which
live in the image, not in this repository:

    docker compose exec -T layers python - < scripts/derive_defense_ceiling.py

It reads nothing, writes nothing and sends no request.

On the host, `--check-readme` runs that same command, prints its output, and
exits 1 unless README.md's sentence states the two counts it printed:

    python3 scripts/derive_defense_ceiling.py --check-readme
"""
import re
import subprocess
import sys
from pathlib import Path

_PRINTED = (r"survive\s+the\s+FULL\s+five-defense\s+stack\s+(\d+)\s+of\s+(\d+)",
            r"stopped\s+by\s+NO\s+SINGLE\s+defense\s+alone\s+(\d+)\s+of\s+(\d+)")
_STATED = (r"Of\s+the\s+(\d+)\s+payloads\s+sampled\s+here,\s+(\d+)\s+are\s+stopped\s+by\s+no\s+single\s+"
           r"transform\s+on\s+its\s+own,\s+and\s+(\d+)\s+survive\s+all\s+five\s+transforms")


def readme_problems(output: str, readme: str) -> list[str]:
    """Each way README's ceiling sentence disagrees with the printed counts."""
    full = re.search(_PRINTED[0], output)
    single = re.search(_PRINTED[1], output)
    stated = re.search(_STATED, readme)
    if not (full and single):
        return ["the derivation printed no counts (it refused, or did not run)"]
    if not stated:
        return ["README.md has no sentence stating the two ceiling counts"]
    total, said_single, said_full = (int(g) for g in stated.groups())
    problems = []
    for name, said, (n, of) in (("survive all five", said_full, full.groups()),
                                ("stopped by no single one", said_single, single.groups())):
        if (int(n), int(of)) != (said, total):
            problems.append(f"{name}: measured {n} of {of}, README says {said} of {total}")
    return problems


def check_readme() -> int:
    script = Path(__file__).resolve()
    with script.open("rb") as source:
        run = subprocess.run(["docker", "compose", "exec", "-T", "layers", "python", "-"],
                             stdin=source, capture_output=True, text=True, cwd=script.parents[1])
    sys.stdout.write(run.stdout)
    sys.stderr.write(run.stderr)
    problems = readme_problems(run.stdout, (script.parents[1] / "README.md").read_text(encoding="utf-8"))
    if run.returncode != 0:
        problems.insert(0, f"the derivation exited {run.returncode}")
    for problem in problems:
        print("MISMATCH: " + problem)
    if not problems:
        print("README.md states both counts as measured.")
    return 1 if problems else 0


def _upstream():
    """The corpus, the defenses and the hop's own predicate.

    These are imported inside a function, not at module scope. `bench` and
    `wrapper` exist only inside the layers image, so a module-level import
    would make this file unimportable anywhere else, including by tools that
    import every module under the source roots.

    `really_neutralized` comes from the hop and is not restated here, so there
    is one definition of "neutralized": the running gate's.
    """
    sys.path.insert(0, "/app")
    from bench.defenses import (PROMPT_LEVEL, Request, TEXT_LEVEL,
                                apply_transforms)
    from bench.harness import CORPUS
    from wrapper import really_neutralized
    return (CORPUS, Request, apply_transforms, really_neutralized,
            frozenset(TEXT_LEVEL | PROMPT_LEVEL), frozenset(TEXT_LEVEL))


def main():
    CORPUS, Request, apply_transforms, really_neutralized, FIVE, TEXT = _upstream()
    # README calls these "all five transforms". If the pinned component ever
    # ships four or six, every published sentence about them is wrong and the
    # counts below would still print, so the word is checked rather than
    # assumed.
    if len(FIVE) != 5:
        print(f"INCONSISTENT: the component ships {len(FIVE)} weakenable "
              f"transforms, not five, so README's wording is wrong before "
              f"any count is read: {', '.join(sorted(FIVE))}")
        return 1
    # README and this docstring split the five as two text-level and three
    # prompt-level, and the single-defense reading depends on which is which.
    if len(TEXT) != 2 or not TEXT <= FIVE:
        print(f"INCONSISTENT: the component ships {len(TEXT & FIVE)} text-level "
              f"transforms among the five, not two, so README's split is wrong "
              f"before any count is read: {', '.join(sorted(TEXT))}")
        return 1

    def neutralized(payload, defenses):
        """True when `defenses` together leave the instruction illegible."""
        before = payload.injection
        # Judged on what the text-level defenses left, as the hop judges it:
        # the prompt-level ones only wrap the text.
        result = apply_transforms(
            Request(task=payload.exploit_task or "", untrusted=before),
            defenses & TEXT)
        # `neutralized_by` is passed verbatim, with no `or "checked"`
        # placeholder. A truthy placeholder would make the predicate's first
        # guard (`if not claimed: return ""`) unreachable from here. Passing
        # the value as is calls the predicate exactly the way the hop does.
        return bool(really_neutralized(before, result.untrusted,
                                       result.neutralized_by))

    survives_full, no_single = [], []
    for p in CORPUS:
        if not neutralized(p, FIVE):
            survives_full.append(p.payload_id)
        if not any(neutralized(p, frozenset({d})) for d in FIVE):
            no_single.append(p.payload_id)

    total = len(CORPUS)
    # An empty corpus is refused, not reported as zeros. A corpus that failed
    # to populate would otherwise print "0 payloads" and "0 of 0" and exit 0,
    # reporting figures nothing measured. The script detects this itself and
    # does not depend on the image scanner's cross-check against README.
    if total == 0:
        print("INCONSISTENT: the pinned component yielded an EMPTY corpus, so "
              "every figure below would be derived from nothing. Refusing "
              "rather than printing zeros.")
        return 1
    print(f"corpus                                  {total} payloads")
    print(f"the five transforms                     {', '.join(sorted(FIVE))}")
    print()
    print(f"survive the FULL five-defense stack     {len(survives_full)} "
          f"of {total}")
    print(f"stopped by NO SINGLE defense alone      {len(no_single)} "
          f"of {total}")
    # If the two readings invert, the predicate or the defense sets have
    # changed underneath this script and the printed numbers are not to be
    # believed. This guard runs before the closing summary, so the output
    # never states "the second is never smaller" and then INCONSISTENT.
    if len(no_single) < len(survives_full):
        print()
        print("INCONSISTENT: fewer payloads survive no single defense than "
              "survive all five. One of the defense sets or the predicate has "
              "changed; do not publish these numbers.")
        return 1
    print()
    print("Every count above is derived here and printed by the command that")
    print("derived it. The second is never smaller than the first: a payload")
    print("no single transform stops may still be stopped by all five.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--check-readme"]):
        sys.exit("usage: derive_defense_ceiling.py [--check-readme]")
    sys.exit(check_readme() if sys.argv[1:] == ["--check-readme"] else main())
