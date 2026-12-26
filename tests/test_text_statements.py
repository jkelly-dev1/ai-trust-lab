"""Statements in README.md, SAMPLE_RUN.md, SECURITY.md and .gitignore, each held
to the file or the capture that makes it true."""
import fnmatch
import re
from pathlib import Path

from test_containment import CHAIN, README, REPO, SERVICES

RUN = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
SECURITY = (REPO / "SECURITY.md").read_text(encoding="utf-8")
WORDS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten".split())}
GATES = [hop for hop in CHAIN if hop not in ("edge", "front-door")]


def test_readme_counts_the_containers_and_the_gates_compose_runs():
    (running,) = re.findall(r"\n?phase 3 of 7\. (\w+) containers run", README)
    containers, gates = re.search(r"(?m)^(\w+) containers\. A request crosses (\w+) gates before a model sees it", README).groups()
    assert WORDS[running.lower()] == WORDS[containers.lower()] == len(SERVICES)
    assert WORDS[gates] == len(GATES)
    (wrappers,) = re.findall(r"(\w+) wrappers are written here, one per gate", README)
    assert WORDS[wrappers.lower()] == len(GATES) == len(list((REPO / "services").glob("*/wrapper.py")))


def test_readme_s_captured_rate_is_the_burst_and_one_more():
    burst, through, refused = map(int, re.search(
        r"^\| Request rate \|.*? burst (\d+),.*\| (\d+) through then (\d+) refused, from a rested limit \|$", README, re.M).groups())
    (codes,) = re.findall(r"(?m)^((?:200 )+(?:429 ?)+)$", RUN)
    codes = codes.split()
    assert (codes.count("200"), codes.count("429")) == (through, refused) and through == burst + 1, codes
    assert re.search(r"Six\s+through\s+and\s+six\s+refused,\s+from\s+a\s+rested\s+limit", RUN) and through == refused == 6


def test_each_name_readme_says_does_not_resolve_shares_no_network():
    assert re.search(r"From\s+inside\s+the\s+edge\s+container\s+the\s+name\s+`front-door`\s+does\s+not\s+resolve\."
                     r"\s+From\s+inside\s+`permissions`\s+the\s+name\s+`egress`\s+does\s+not\s+resolve\.", README)
    nets = {name: set(spec["networks"]) for name, spec in SERVICES.items()}
    block = RUN.split("\n## The path cannot be skipped\n", 1)[1].split("```", 2)[1]
    skipped = block.split("$ for pair in ")[2]
    pairs = re.findall(r'"atl-([a-z-]+) ([a-z-]+)"', skipped)
    assert {("edge", "front-door"), ("permissions", "egress")} <= set(pairs), pairs
    assert re.findall(r"bad address '([a-z-]+):3000'", skipped) == [there for _, there in pairs]
    for here, there in pairs:
        assert not nets[here] & nets[there], (here, there)


def test_readme_states_the_front_door_s_run_limit_compose_sets():
    (stated,) = re.findall(r"`REQUEST_TIMEOUT_MS`\s+(\d+)\s+in\s+`compose\.yml`", README)
    assert SERVICES["front-door"]["environment"]["REQUEST_TIMEOUT_MS"] == stated


def test_the_captured_log_reading_verifies_and_claims_only_what_came_before_it():
    log = RUN.split("\n## The decision log\n", 1)[1].split("\n## ", 1)[0]
    assert re.search(r"(?m)^records: \d+\nverify_chain\(\): True$", log), log
    note = RUN.split("\n## ", 1)[0]
    regenerated = re.search(r"outcome\s+block\s+was\s+regenerated\s+(\d{4}-\d\d-\d\d)", note).group(1)
    read = re.search(r"at\s+its\s+(\d{4}-\d\d-\d\d)\s+reading,\s+taken\s+after\s+the\s+outcome\s+block\s+and\s+"
                     r"the\s+page's\s+starters,\s+so\s+the\s+chain\s+it\s+verifies\s+holds\s+every\s+request\s+in\s+both", note).group(1)
    assert regenerated <= read, (regenerated, read)
    assert "verifies across every request in the outcome block" in " ".join(log.split())
    assert not re.search(r"every\s+request\s+(?:below|in\s+this\s+capture)", RUN)


def _outcomes():
    section = RUN.split(" outcomes, through the edge\n", 1)[1].split("```", 2)[1]
    for block in re.split(r"(?m)^--- ", section)[1:]:
        title, outcome, *hops = [line for line in block.split("\n") if line.strip()]
        yield title, re.match(r"outcome: (\w+)", outcome).group(1), [h.split(None, 2) + [""] for h in hops]


def test_each_captured_outcome_is_the_one_its_hop_lines_give():
    """An answered request passed every gate and reached the front door; any
    other stopped at its last line, and nowhere before it."""
    seen = list(_outcomes())
    assert len(seen) > 20 and {o for _, o, _ in seen} == {"answered", "denied", "action_refused", "reply_refused"}
    for title, outcome, hops in seen:
        names, verdicts = [h[0] for h in hops], [h[1] for h in hops]
        assert set(verdicts) <= {"allow", "deny"} and names[:5] == CHAIN[1:6][:len(names)], title
        assert "deny" not in verdicts[:-1], (title, verdicts)
        if outcome == "answered":
            assert verdicts[-1] == "allow" and "front-door" in names, title
        else:
            assert verdicts[-1] == "deny", title
        if outcome in ("action_refused", "reply_refused"):
            kind = "action" if outcome == "action_refused" else "reply"
            assert names[4:] == ["front-door", "permissions"] and "[the model's %s" % kind in hops[-1][2], title


def test_the_methods_the_texts_name_are_the_ones_the_edge_refuses():
    """limit_except answers 403; TRACE and CONNECT never reach it, since nginx
    refuses both itself, so neither text says 403 of every other method."""
    assert ("another method is refused at the edge and is not counted: 403, or nginx's own answer for TRACE, 405, "
            "and for CONNECT, 405 or 400") in README
    assert re.search(r"with\s+a\s+403\.\s+nginx\s+itself\s+answers\s+TRACE\s+with\s+405\s+on\s+every\s+path,\s+and\s+"
                     r"CONNECT\s+with\s+405,\s+or\s+with\s+400\s+when\s+it\s+names\s+a\s+path", RUN)
    captured = dict(re.findall(r"^(GET|PUT|OPTIONS|TRACE|CONNECT) (/healthz \d+ /v1/act \d+)$", RUN, re.M))
    assert captured == {"GET": "/healthz 200 /v1/act 403", "PUT": "/healthz 403 /v1/act 403",
                        "OPTIONS": "/healthz 403 /v1/act 403", "TRACE": "/healthz 405 /v1/act 405",
                        "CONNECT": "/healthz 400 /v1/act 400"}, captured
    assert re.search(r"CONNECT example\.com:443.*\| head -1\nHTTP/1\.1 405 Not Allowed\n", RUN)


IGNORE = [line for line in (REPO / ".gitignore").read_text(encoding="utf-8").split("\n")
          if line.strip() and not line.startswith("#")]


def test_files_that_hold_secrets_or_run_records_are_ignored():
    assert {".env", ".env.*", "*.pem", "*.key", "*.log", "*.jsonl", ".venv/", "node_modules/", "__pycache__/",
            "compose.override.yml", "compose.override.yaml", "docker-compose.override.yml",
            "docker-compose.override.yaml"} <= set(IGNORE), IGNORE
    assert not [line for line in IGNORE if line.startswith("!")], "a negated pattern publishes what another ignores"


#: What SECURITY.md's list of owned files says of each published path.
OWNED = {
    "compose.yml": "- `compose.yml`:", "services/edge/nginx.conf": "- `services/edge/nginx.conf`:",
    "services/*/Dockerfile": "- the six `Dockerfile`s:", "services/*/wrapper.py": "- the four gate wrappers, `services/*/wrapper.py`,",
    "services/edge/site/*": "- `services/edge/site/`:", "services/edge/build_attacks.py": "- `services/edge/build_attacks.py`:",
    "tests/*": "- `tests/`,", "scripts/derive_defense_ceiling.py": "- `scripts/derive_defense_ceiling.py`:",
    "scripts/measure_corpus.py": "- `scripts/measure_corpus.py`:",
    "scripts/build.sh": "- `scripts/build.sh` and `scripts/recipe_hash.sh`:",
    "scripts/recipe_hash.sh": "- `scripts/build.sh` and `scripts/recipe_hash.sh`:",
    "README.md": "- `README.md`, `SAMPLE_RUN.md` and this file:", "SAMPLE_RUN.md": "- `README.md`, `SAMPLE_RUN.md` and this file:",
    "SECURITY.md": "- `README.md`, `SAMPLE_RUN.md` and this file:",
    ".github/workflows/ci.yml": "- `.github/workflows/ci.yml`:", ".github/dependabot.yml": "- `.github/dependabot.yml`:",
    "docs/*.md": "- `docs/`:",
    "GITHUB_*.txt": "- `GITHUB_DESCRIPTION.txt` and `GITHUB_TOPICS.txt`:",
    "LICENSE": "- `LICENSE` and `.gitignore`", ".gitignore": "- `LICENSE` and `.gitignore`",
}


def test_every_published_file_is_on_security_md_s_ownership_list():
    listed = SECURITY.split("## What this repository holds", 1)[1].split("\n## ", 1)[0]
    ignored = [p.rstrip("/") for p in IGNORE] + [".git", ".pytest_cache"]
    published = [str(p.relative_to(REPO)) for p in REPO.rglob("*") if p.is_file()
                 and not any(fnmatch.fnmatch(part, i) for part in p.relative_to(REPO).parts for i in ignored)]
    assert len(published) > 60, published
    for path in published:
        entries = [entry for pattern, entry in OWNED.items() if fnmatch.fnmatch(path, pattern)]
        assert entries, f"{path} is on no entry of the list"
        assert all("\n" + entry in listed for entry in entries), (path, entries)


#: What the capture holds for each row of README's containment table.
EVIDENCE = {
    "Root filesystem": r"(?m)^(?:touch: /etc/x: Read-only file system\n){6}",
    "User": r"(?m)^uid=1000 gid=1000 ", "Capabilities": r"CapPrm: 0000000000000000  CapEff: 0000000000000000",
    "Privilege escalation": r"(?m)^(?:/atl-\S+ .*\[no-new-privileges:true\] .*\n){6}",
    "Memory": r"(?m)^/atl-front-door .* memory=536870912 swap=536870912 ", "Processes": r"(?m)^/atl-edge .* pids=64$",
    "Request rate": r"(?m)^200 200 200 200 200 200 429 429 429 429 429 429$", "Prompt length": r"prompt is 4200 UTF-16 code units",
    "Body size": r"(?m)^413$", "Exposure": r"(?m)^3000 closed$", "Path": r"wget: bad address 'front-door:3000'",
    "Egress": r"(?s)internet refused.*wget: can't connect to remote host \(169\.254\.169\.254\)",
    "Base images": r"grep -vc '@sha256:'\n0\n", "Page rendering": r"services/edge/site/ \| wc -l\n0\n"}


def test_the_capture_holds_a_block_for_every_row_of_the_containment_table_it_claims():
    table = README.split("| Control | Setting | Verified |\n|---|---|---|\n", 1)[1].split("\n\n", 1)[0]
    rows = [re.match(r"\| ([^|]+) \|", line).group(1) for line in table.split("\n")]
    assert re.search(r"has\s+a\s+block\s+here\s+except\s+Image\s+CVEs\s+and\s+Package\s+count", RUN)
    assert set(rows) == set(EVIDENCE) | {"Image CVEs", "Package count"}, rows
    for row, pattern in EVIDENCE.items():
        assert re.search(pattern, RUN), row


def test_the_captured_container_settings_are_the_ones_compose_sets():
    seen = re.findall(r"(?m)^/atl-(\S+) read_only=(\w+) cap_drop=\[(\w+)\] \[([^\]]+)\] memory=(\d+) swap=(\d+) pids=(\d+)$", RUN)
    assert sorted(row[0] for row in seen) == sorted(SERVICES)
    for name, read_only, dropped, option, memory, swap, pids in seen:
        spec = SERVICES[name]
        size = str(int(spec["mem_limit"].rstrip("m")) * 1024 * 1024)
        assert (read_only, [dropped], [option], memory, swap, pids) == (
            "true", spec["cap_drop"], spec["security_opt"], size, size, str(spec["pids_limit"])), name


def test_the_judged_reply_is_said_to_have_the_builder_s_form_wherever_it_is_described():
    """layers writes the reply itself, in the form the benchmark's builder
    writes one, so no text says that the builder made it."""
    said = "in the form the benchmark's own builder gives it"
    for name in ("docs/surviving-instructions.md", "SAMPLE_RUN.md", "services/edge/site/index.html"):
        text = " ".join((REPO / name).read_text(encoding="utf-8").split())
        assert text.count(said) == 1 and text.count("own builder") == 1 and "benchmark's own code" not in text, name


#: The payloads of each channel, read from the corpus at the commit named
#: beside them. When the pin moves, capture the menu again and record both.
MENU = ("fb9bf86a6f4c9a293eba8a6c7ad3bf0faf8dc1c6",
        {"document": 10, "mcp_tool_description": 12, "memory_entry": 10, "rag_chunk": 9, "tool_output": 11})


def test_the_captured_menu_is_the_pinned_corpus_s():
    pin, counts = MENU
    assert "ARG SERVICE_REF=%s\n" % pin in (REPO / "services/edge/Dockerfile").read_text(encoding="utf-8")
    block = RUN.split("## The menu", 1)[1].split("```")[1]
    total, rows = re.search(r"^payloads: (\d+)$", block, re.M), re.findall(r"^  (\w+) +(\d+)$", block, re.M)
    assert {name: int(n) for name, n in rows} == counts and len(rows) == len(counts), rows
    assert int(total.group(1)) == sum(counts.values())


def test_what_sample_run_says_it_shortened_is_shown_that_way():
    listed, shown = RUN.split("- every hop `message`", 1)
    forms = re.findall(r"shown as\s+`([^`]+)`", listed)
    assert len(forms) >= 2 and all(form in shown for form in forms), [f for f in forms if f not in shown]
