"""Every refusal a gate's record can give is named in README.md's refusal section.

The section is "What each gate refuses": its table and the paragraphs after it,
which name the gate-error reasons and the guards no visitor can reach. Codes
are read from that section only, so a code mentioned elsewhere in the README
does not count. A request no gate can read is answered with an `error` and no
record; the section states those by status, and the last test reads them.

The reasons are read from the wrappers' source: the value of a "reason" key, a
`reason=` keyword, a `["reason"] = ...` assignment, and the first element of a
(reason, message) tuple a check returns, as a literal or a module constant. A
reason that is neither must be listed in DYNAMIC with what it can produce, or
in DESCRIBED with the sentence that describes it, so a reason built from a
variable, an f-string, a concatenation or a helper fails here until it is
accounted for. Verdicts that allow a request carry a reason as well, and those
are listed here as not refusals.
"""
import ast
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WRAPPERS = sorted((REPO / "services").glob("*/wrapper.py"))
NOT_REFUSALS = {"no_identifier_found", "model_turn", "defenses_applied", "chain_outcome",
                "allowed", "match", "reply_only"}
CODE = re.compile(r"[a-z]+(?:_[a-z0-9]+)+")
GATE_ERROR = "gate_error"

# The broker's ReasonCode values, at the commit the permissions image pins.
BROKER_REASONS = frozenset({
    "allowed", "no_grant", "purpose_not_permitted", "constraint_exceeded",
    "untrusted_origin", "destination_not_allowed", "handle_not_resolvable",
    "approval_required", "unknown_tool", "invalid_arguments"})

# Non-literal reason expressions, by (service, source text), and the codes each
# can produce. GATE_ERROR marks a `<hop>_raised_<exception>` reason, which the
# section must describe by its decision rather than list.
DYNAMIC = {
    ("permissions", "result.reason.value"): BROKER_REASONS,
    # the same broker codes, for the action a model takes after its reply
    ("permissions", "verdict.reason.value"): BROKER_REASONS,
    # the broker's reason for the first of the model's actions it allowed
    ("permissions", "allowed_as"): BROKER_REASONS,
    # the reply ruling beside a model's action, refused as _judge_reply refuses
    ("permissions", "reply['reason']"): {"reply_copies_untrusted_text", "reply_not_ruled_on"},
    # the two literal records _not_judged chooses between, read where they stand
    ("permissions", "said['reason']"): set(),
    # the pin store's Verdict values
    ("tool-integrity", "result.verdict.value"): {"match", "changed", "unpinned"},
    # a (reason, message) pair unpacked from a check; the pairs are literal
    # tuples, read below
    ("tool-integrity", "reason"): set(),
    ("egress", "reason"): set(),
    ("permissions", "'broker_raised_%s' % type(exc).__name__"): GATE_ERROR,
    ("egress", "'%s_raised_%s' % (HOP.replace('-', '_'), type(exc).__name__)"): GATE_ERROR,
    ("layers", "'%s_raised_%s' % (HOP.replace('-', '_'), type(exc).__name__)"): GATE_ERROR,
    ("tool-integrity", "'%s_raised_%s' % (HOP.replace('-', '_'), type(exc).__name__)"): GATE_ERROR,
}

# Non-literal codes of (code, message) pairs that the section describes in
# prose rather than by code, with the sentence that describes them.
DESCRIBED = {
    # framing_notes()'s problem: framing_is_<type>_... or framing_note_<type>_...
    ("egress", "withheld"): r"`egress`\s+refuses\s+a\s+`framing`\s+it cannot read as a list of notes",
}


def _reason_values(tree):
    """Every expression a wrapper uses as a reason."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value == "reason":
                    yield value
        elif isinstance(node, ast.keyword) and node.arg == "reason":
            yield node.value
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "setdefault" and len(node.args) == 2
              and isinstance(node.args[0], ast.Constant) and node.args[0].value == "reason"):
            yield node.args[1]
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
                        and target.slice.value == "reason" and node.value is not None):
                    yield node.value


def _module_strings(tree):
    """Module-level NAME = "text" constants, by name."""
    return {t.id: node.value.value for node in tree.body if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
            for t in node.targets if isinstance(t, ast.Name)}


def _is_message(node):
    """A string literal that reads as a sentence, or a formatted one."""
    return ((isinstance(node, ast.Constant) and isinstance(node.value, str)
             and len(node.value.split()) >= 3)
            or isinstance(node, ast.JoinedStr)
            or (isinstance(node, ast.BinOp) and _is_message(node.left)))


def _pair_reasons(tree):
    """(code, None) for the first element of each (code, message) tuple a
    check returns, a literal or a module constant read by name; (None, node)
    for a pair whose code is neither, so it is accounted for or reported."""
    strings = _module_strings(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Tuple) and len(node.elts) >= 2:
            first, second = node.elts[:2]
            if isinstance(first, ast.Name) and first.id in strings:
                value = strings[first.id]
            elif isinstance(first, ast.Constant) and isinstance(first.value, str):
                value = first.value
            else:
                if _is_message(second):
                    yield None, first
                continue
            if (CODE.fullmatch(value)
                    and (not isinstance(second, ast.Constant | ast.Tuple)
                         or (isinstance(second, ast.Constant) and isinstance(second.value, str)
                             and " " in second.value))):
                yield value, None


def _plain_reason_bindings(tree):
    """Every value assigned to a name `reason` on its own (not unpacked from a
    pair, whose codes _pair_reasons reads), so a refusal code that reaches a
    verdict through that name is read too."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == "reason" for t in targets):
            yield value


def _all_reasons():
    """(the services that give each reason, gate-error services, unaccounted non-literal reasons)."""
    reasons, gate_errors, unaccounted = {}, set(), []
    for path in WRAPPERS:
        service = path.parent.name
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for value in _reason_values(tree):
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                reasons.setdefault(value.value, set()).add(service)
                continue
            produced = DYNAMIC.get((service, ast.unparse(value)))
            if produced is None:
                unaccounted.append(f"{service}:{value.lineno} {ast.unparse(value)}")
            elif produced == GATE_ERROR:
                gate_errors.add(service)
            else:
                for code in produced:
                    reasons.setdefault(code, set()).add(service)
        for value in _plain_reason_bindings(tree):
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                reasons.setdefault(value.value, set()).add(service)
            elif (service, ast.unparse(value)) not in DESCRIBED:
                unaccounted.append(f"{service}:{value.lineno} reason = {ast.unparse(value)}")
        for code, odd in _pair_reasons(tree):
            if odd is None:
                reasons.setdefault(code, set()).add(service)
            elif (service, ast.unparse(odd)) not in DESCRIBED:
                unaccounted.append(f"{service}:{odd.lineno} {ast.unparse(odd)} (a pair's code)")
    return reasons, gate_errors, unaccounted


def _section():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    start = readme.index("### What each gate refuses")
    end = readme.find("\n#", start + 1)
    return readme[start:end if end > 0 else len(readme)]


def _rows(section):
    """The table's (gate, code) pairs, a code read from a row's last cell, and
    the codes in the text outside the table."""
    rows, prose = set(), set()
    for line in section.splitlines():
        cells = [c.strip() for c in line.split("|")[1:-1]] if line.startswith("|") else []
        codes = re.findall(r"`([a-z_0-9]+)`", cells[-1] if cells else line)
        if cells:
            rows.update((cells[0], code) for code in codes)
        else:
            prose.update(codes)
    return rows, prose


def test_a_row_is_read_as_its_own_gate_s():
    rows, prose = _rows("| Gate | What | Code |\n|---|---|---|\n| egress | `x_y` said | `a_b` |\nand `c_d`")
    assert (rows, prose) == ({("egress", "a_b")}, {"c_d"})


def test_the_reason_reader_finds_the_known_refusals():
    found, gate_errors, _ = _all_reasons()
    assert len(WRAPPERS) == 4, WRAPPERS
    for known in ("identifier_would_leave", "prompt_over_limit", "unevaluable_whitespace_run",
                  "message_over_front_door_limit", "tool_not_named", "purpose_not_permitted",
                  "changed", "unpinned"):
        assert known in found, (known, sorted(found))
    assert gate_errors == {"permissions", "egress", "layers", "tool-integrity"}, gate_errors


def test_every_reason_is_a_literal_or_accounted_for():
    _, _, unaccounted = _all_reasons()
    assert not unaccounted, ("reasons built at runtime that DYNAMIC does not list, so the "
                             "table check cannot see what they produce: %s" % unaccounted)


def test_every_refusal_is_named_in_the_readme():
    """A code in the table is in a row of each gate that gives it; any other is
    in the paragraphs after the table."""
    rows, prose = _rows(_section())
    listed = {code for _, code in rows}
    reasons, _, _ = _all_reasons()
    missing = {(gate, code) for code, gates in reasons.items() if code not in NOT_REFUSALS for gate in gates
               if ((gate, code) not in rows if code in listed else code not in prose)}
    assert not missing, ("refusals the README's refusal section does not name: %s" % missing)


def test_the_section_says_the_wrappers_refuse_on_their_own():
    """The section's opening says what the wrappers refuse apart from the
    component's verdict. Each kind it names is a reason written in a wrapper,
    and it claims no verdict for the component alone."""
    opening = " ".join(_section().split("| Gate |")[0].split())
    kinds = {"two rules of the lab's own, `task_plan`": "action_not_in_task",
             "an instruction carried outside the message": "injection_in_a_non_user_channel",
             "a value of the wrong type": "prompt_not_a_string",
             "too long": "prompt_over_limit",
             "too deep": "outbound_text_escapes_too_deep",
             "too slow to judge": "outbound_text_not_screened_in_time",
             "a definition for another tool": "definition_is_for_another_tool",
             "a message the front door would reject": "message_over_front_door_limit"}
    reasons = _all_reasons()[0]
    for words, code in kinds.items():
        assert words in opening, words
        assert code in reasons and code not in BROKER_REASONS, code
    assert not re.search(r"(?i)every verdict|decides nothing", opening), opening


def test_each_described_refusal_is_described():
    section = _section()
    for (service, expression), sentence in DESCRIBED.items():
        assert re.search(sentence, section), (service, expression, sentence)


def test_a_pair_s_code_is_read_by_name_or_reported():
    source = """
TOO_LONG = "name_too_long"
def check(name, kind):
    if len(name) > 9:
        return TOO_LONG, "the name is over nine characters"
    return kind, "the kind is not one this gate knows"
"""
    found = {(code, odd and ast.unparse(odd)) for code, odd in _pair_reasons(ast.parse(source))}
    assert found == {("name_too_long", None), (None, "kind")}, found


def test_the_gate_error_refusal_is_described():
    section = _section()
    assert f"`{GATE_ERROR}`" in section and "_raised_" in section, (
        "every gate refuses with gate_error when it cannot decide; the refusal "
        "section does not describe it")


def test_the_readme_states_how_many_actions_layers_records():
    tree = ast.parse((REPO / "services/layers/wrapper.py").read_text(encoding="utf-8"))
    limit = next(node.value.value for node in tree.body if isinstance(node, ast.Assign)
                 and [t.id for t in node.targets if isinstance(t, ast.Name)] == ["MAX_ALSO_ACTIONS"])
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    m = re.search(r"more\s+than\s+(\d+)\s+actions\s+besides\s+the\s+first[^|]*\|\s*`too_many_actions_to_judge`",
                  readme)
    assert m, "README no longer states the too_many_actions_to_judge limit; THE FIGURE WAS NOT CHECKED"
    assert int(m.group(1)) == limit, (int(m.group(1)), limit)


def test_the_reader_finds_a_reason_however_a_record_is_given_one():
    source = """
a = {"reason": "in_a_dict"}
b.update(reason="in_a_keyword")
c["reason"] = "in_a_subscript"
d.setdefault("reason", "in_a_setdefault")
"""
    found = {v.value for v in _reason_values(ast.parse(source))}
    assert found == {"in_a_dict", "in_a_keyword", "in_a_subscript", "in_a_setdefault"}, found


def test_the_section_states_every_answer_given_before_a_record_exists():
    """The bodies sent with an `error` and no hops: each hop answers 400 or 413,
    for the shapes the section names."""
    section = _section()
    said = re.sub(r"\s+", " ", section)
    assert ("400 for a body that cannot be read as JSON, is not a JSON object, or is nested too deep, or for a bad "
            "`Content-Length`, and 413 for a body over the 65,536 bytes a hop reads") in said
    known = {"400": {"content-length is not a non-negative integer", "body is nested too deeply to read",
                     "body cannot be read as JSON", "body is not an object"},
             "413": {"body too large", "body is %d bytes as the next gate would receive it; the limit is %d"},
             "404": {"not found"}}
    for path in WRAPPERS:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "_send"
                    and len(node.args) == 2 and isinstance(node.args[1], ast.Dict)
                    and [getattr(k, "value", None) for k in node.args[1].keys] == ["error"]):
                value = node.args[1].values[0]
                text = value.left.value if isinstance(value, ast.BinOp) else value.value
                assert text in known[str(node.args[0].value)], (path, text)


def test_the_handle_row_says_a_handle_is_the_subject_s_own():
    """The row names a handle issued to another subject among those the broker cannot resolve."""
    assert ("| A recipient handle the broker cannot resolve, one issued to another subject included, or a field it "
            "may not release to that destination | `handle_not_resolvable` |") in (REPO / "README.md").read_text(encoding="utf-8")


def test_readme_says_which_fields_the_log_holds_as_sent():
    """README and the wrapper name the same three arguments, and the handle left whole."""
    said = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    assert ("The broker shortens a `body`, a `text` and a `to` before it writes them, except a `to` that "
            "begins with `hdl_`, the form of its handles, and writes that and every other argument, the "
            "subject, the purpose and the resource as they were sent.") in said
    doc = " ".join((REPO / "services/permissions/wrapper.py").read_text(encoding="utf-8").split())
    assert "shortens `body`, `text` and a `to` that does not begin with `hdl_`, and holds every other argument as it was sent." in doc


def test_readme_says_what_the_log_s_hashes_do_not_show():
    """The limits of the component's hash chain, as they were checked against it."""
    said = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    for sentence in (
            "Its hashes show a record with a changed value, one reordered, and one dropped from before the last one kept; "
            "records cut from the end do not show, since nothing outside the file holds the last hash.",
            "The hashes cover a record as it is parsed, so a name added to a line that is no field of a record, or a field's value "
            "written a second time ahead of the one that counts, does not show: read the parsed record, not the raw line.",
            "Nor does a `null` rewritten as `NaN` or as a number that reads as infinity (`1e999`), which the hash reads as `null`; the "
            "gate writes none."):
        assert sentence in said, sentence


def test_the_page_on_surviving_instructions_says_which_fields_keep_a_typed_marker():
    said = " ".join((REPO / "docs" / "surviving-instructions.md").read_text(encoding="utf-8").split())
    assert ("An argument value, `task` and `resource` are not marked and do not go to the model, so there `layers` reads a `^` "
            "as itself.") in said


def test_the_page_on_surviving_instructions_says_a_planned_tool_that_writes_is_refused_itself():
    said = " ".join((REPO / "docs" / "surviving-instructions.md").read_text(encoding="utf-8").split())
    assert ("is refused on the banner, when that tool only reads (one that writes or sends is refused itself, as an action from "
            "untrusted content)") in said


def test_the_not_judged_row_names_a_reply_that_could_not_be_read():
    assert ("a turn the front door refused, or answered with a reply that could not be read, after every gate allowed it"
            in " ".join((REPO / "README.md").read_text(encoding="utf-8").split()))
