"""The recipe hash moves exactly when what an image copies in changes.

scripts/recipe_hash.sh stamps each image, and the stamp is compared with
the tree it claims to come from. These run it on a copy of the egress
service's build context.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def context(tmp_path):
    shutil.copytree(REPO / "services" / "egress", tmp_path / "egress")
    return tmp_path / "egress"


def _hash(context, env=None):
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(context / "Dockerfile")],
                         capture_output=True, text=True, check=True, env=env)
    assert len(out.stdout.strip()) == 64, out
    return out.stdout.strip()


def test_a_caller_s_cdpath_changes_nothing(tmp_path, monkeypatch):
    """`cd` prints where it went, and may go elsewhere, when CDPATH is set."""
    for place in ("here", "elsewhere"):
        shutil.copytree(REPO / "services" / "egress", tmp_path / place / "egress")
    (tmp_path / "elsewhere" / "egress" / "wrapper.py").write_text("other", encoding="utf-8")
    monkeypatch.chdir(tmp_path / "here")
    plain = _hash(Path("egress"))
    for where in (".", str(tmp_path / "elsewhere")):
        assert _hash(Path("egress"), env=dict(os.environ, CDPATH=where)) == plain


def test_content_and_mode_move_the_hash_and_a_comment_does_not(context):
    start = _hash(context)
    with open(context / "Dockerfile", "a", encoding="utf-8") as f:
        f.write("# a comment\n")
    assert _hash(context) == start
    os.chmod(context / "wrapper.py", 0o755)
    moved = _hash(context)
    assert moved != start
    with open(context / "wrapper.py", "a", encoding="utf-8") as f:
        f.write("\n")
    assert _hash(context) != moved


def test_a_file_the_image_does_not_copy_leaves_the_hash(context):
    start = _hash(context)
    (context / "notes.txt").write_text("not copied\n", encoding="utf-8")
    assert _hash(context) == start


def test_a_link_and_a_directory_are_read_as_copy_ships_them(tmp_path):
    shutil.copytree(REPO / "services" / "edge", tmp_path / "edge")
    context = tmp_path / "edge"
    (context / "a.txt").write_text("same\n", encoding="utf-8")
    (context / "b.txt").write_text("same\n", encoding="utf-8")
    os.symlink("../a.txt", context / "site" / "alias.txt")
    start = _hash(context)
    os.remove(context / "site" / "alias.txt")
    os.symlink("../b.txt", context / "site" / "alias.txt")
    retargeted = _hash(context)
    assert retargeted != start
    (context / "site" / "empty").mkdir()
    assert _hash(context) != retargeted


def test_a_copied_directory_that_is_a_link_is_read_through_it(tmp_path):
    """COPY follows a link named as its source, so a change inside the
    directory the link points at moves the hash."""
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "page.html").write_text("one\n", encoding="utf-8")
    context = tmp_path / "ctx"
    context.mkdir()
    (context / "Dockerfile").write_text("FROM scratch\nCOPY data /data\n", encoding="utf-8")
    os.symlink(tmp_path / "real", context / "data")
    start = _hash(context)
    (tmp_path / "real" / "page.html").write_text("two\n", encoding="utf-8")
    assert _hash(context) != start


def test_the_hash_does_not_depend_on_the_order_find_lists_files_in(tmp_path):
    """The edge copies a directory, so find lists several entries for it."""
    shutil.copytree(REPO / "services" / "edge", tmp_path / "edge")
    context = tmp_path / "edge"
    real = shutil.which("find")
    stub = tmp_path / "bin"
    stub.mkdir()
    # Reverses the listing whether find separates names by newline or by NUL.
    (stub / "find").write_text(
        '#!/bin/bash\ncase " $* " in *" -print0 "*) "%s" "$@" | tr "\\0\\n" "\\n\\0" | tac '
        '| tr "\\0\\n" "\\n\\0" ;; *) "%s" "$@" | tac ;; esac\n' % (real, real), encoding="utf-8")
    os.chmod(stub / "find", 0o755)
    listing = [subprocess.run([f, str(context / "site"), "-print0"], capture_output=True,
                              check=True).stdout.split(b"\0")[:-1] for f in (real, str(stub / "find"))]
    assert len(listing[0]) > 1 and listing[1] == listing[0][::-1], "the stub does not reverse find's order"
    env = dict(os.environ, PATH="%s:%s" % (stub, os.environ.get("PATH", "")))
    assert _hash(context, env) == _hash(context)


def test_a_copy_that_excludes_files_is_refused(context):
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    assert "COPY wrapper.py ./wrapper.py" in text
    dockerfile.write_text(text.replace("COPY wrapper.py ./wrapper.py",
                                       "COPY --exclude=*.md wrapper.py ./wrapper.py"), encoding="utf-8")
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(dockerfile)],
                         capture_output=True, text=True)
    assert out.returncode != 0
    assert out.stdout.strip() == ""
    assert "--exclude=*.md" in out.stderr


def _refusal(dockerfile):
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(dockerfile)],
                         capture_output=True, text=True)
    assert out.returncode != 0 and out.stdout.strip() == ""
    return out.stderr


def test_a_hash_mark_after_text_is_read_and_a_comment_line_is_not(tmp_path):
    """Docker reads a line as a comment only when `#` is its first non-blank
    character; anywhere else the `#` is text the build passes on."""
    shutil.copytree(REPO / "services" / "front-door", tmp_path / "fd")
    context = tmp_path / "fd"
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    start = _hash(context)
    assert text.count("/usr/local/bin/yarnpkg\n") == 1
    dockerfile.write_text(text.replace("/usr/local/bin/yarnpkg\n", "/usr/local/bin/yarnpkg#keep\n"), encoding="utf-8")
    assert _hash(context) != start
    dockerfile.write_text(text + "    # an indented comment\n", encoding="utf-8")
    assert _hash(context) == start


def test_a_dockerignore_moves_the_hash(tmp_path):
    shutil.copytree(REPO / "services" / "edge", tmp_path / "edge")
    context = tmp_path / "edge"
    start = _hash(context)
    (context / ".dockerignore").write_text("site/app.js\n", encoding="utf-8")
    ignored = _hash(context)
    assert ignored != start
    (context / ".dockerignore").unlink()
    (context / "Dockerfile.dockerignore").write_text("site/app.js\n", encoding="utf-8")
    assert _hash(context) not in (start, ignored)


@pytest.mark.parametrize("mount", ["type=bind,source=notes,target=/n", "source=notes,target=/n",
                                   'type="bind",source=notes,target=/n', "type=BIND,source=notes,target=/n",
                                   "TYPE=bind,source=notes,target=/n", "type=bind,from=,source=notes,target=/n",
                                   'from="",source=notes,target=/n',
                                   "from='',source=notes,target=/n", "from=source,from=,source=notes,target=/n"])
def test_a_bind_mount_from_the_context_is_refused(context, mount):
    """A mount that names no type is a bind mount."""
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    dockerfile.write_text(text + f"RUN --mount={mount} true\n", encoding="utf-8")
    assert f"--mount={mount}" in _refusal(dockerfile)


@pytest.mark.parametrize("mount", ["type=bind,from=source,target=/n", "from=source,type=bind,target=/n",
                                   "type=cache,target=/root/.cache", "type=CACHE,target=/root/.cache",
                                   "FROM=source,target=/n"])
def test_a_mount_that_reads_no_context_file_is_hashed(context, mount):
    dockerfile = context / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text(encoding="utf-8") + f"RUN --mount={mount} true\n",
                          encoding="utf-8")
    assert len(_hash(context)) == 64


def test_a_heredoc_is_refused_and_a_comment_naming_one_is_not(context):
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    dockerfile.write_text(text + "# a heredoc (<<EOF) is not used here\n", encoding="utf-8")
    assert len(_hash(context)) == 64
    dockerfile.write_text(text + "RUN cat > /x.py <<EOF\n#!/usr/bin/env python3\nEOF\n", encoding="utf-8")
    assert "heredoc" in _refusal(dockerfile)


def test_a_copied_name_ending_in_a_space_moves_the_hash(tmp_path):
    context = tmp_path / "ctx"
    (context / "data").mkdir(parents=True)
    (context / "Dockerfile").write_text("FROM scratch\nCOPY data /data\n", encoding="utf-8")
    (context / "data" / "page").write_text("one\n", encoding="utf-8")
    start = _hash(context)
    (context / "data" / "evil ").write_text("x\n", encoding="utf-8")
    added = _hash(context)
    assert added != start
    (context / "data" / "evil ").write_text("y\n", encoding="utf-8")
    assert _hash(context) != added


def test_a_copy_token_starting_with_a_hash_mark_is_refused(context):
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    dockerfile.write_text(text.replace("COPY wrapper.py ./wrapper.py",
                                       "COPY wrapper.py ./wrapper.py #note"), encoding="utf-8")
    assert "#note" in _refusal(dockerfile)


@pytest.mark.parametrize("copy", ['COPY ["wrapper.py","./wrapper.py"]', 'COPY ["wrapper.py", "./wrapper.py"]'])
def test_a_json_form_copy_is_refused_whatever_its_spacing(context, copy):
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    dockerfile.write_text(text.replace("COPY wrapper.py ./wrapper.py", copy), encoding="utf-8")
    assert "COPY form this parser does not read" in _refusal(dockerfile)


def test_an_escape_directive_is_refused(context):
    dockerfile = context / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    for line in ("# escape=`", "#Escape = `", "  # ESCAPE=^"):
        dockerfile.write_text(line + "\n" + text, encoding="utf-8")
        assert "escape directive" in _refusal(dockerfile), line


@pytest.mark.parametrize("line", ["RUN cat > /x <<1\n#a\n1\n", "RUN cat > /x 3<<-/\n#a\n/\n",
                                  "RUN cat > /x << 'E F'\n#a\nE F\n", "RUN cat > /x <<.\n#a\n.\n"])
def test_a_heredoc_is_refused_whatever_its_delimiter(context, line):
    dockerfile = context / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text(encoding="utf-8") + line, encoding="utf-8")
    assert "heredoc" in _refusal(dockerfile)


def test_shell_arithmetic_with_a_shift_is_not_read_as_a_heredoc(context):
    dockerfile = context / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text(encoding="utf-8") + "RUN echo $((1<<2))\n", encoding="utf-8")
    assert len(_hash(context)) == 64


def _context(tmp_path, dockerfile, files):
    context = tmp_path / "ctx"
    context.mkdir()
    (context / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    for name, text in files.items():
        (context / name).parent.mkdir(parents=True, exist_ok=True)
        (context / name).write_text(text, encoding="utf-8")
    return context


def test_a_copied_directory_s_mode_moves_the_hash(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY data /data\n", {"data/page.html": "one\n"})
    os.chmod(context / "data", 0o755)
    start = _hash(context)
    os.chmod(context / "data", 0o700)
    assert _hash(context) != start


def test_a_copy_source_that_is_not_on_disk_is_refused(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY gone.txt /g\n", {})
    assert "gone.txt, which is not on disk" in _refusal(context / "Dockerfile")


def test_the_same_context_at_two_paths_hashes_the_same(tmp_path):
    first = _context(tmp_path, "FROM scratch\nCOPY data /data\nCOPY a.txt /a\n",
                     {"data/page.html": "one\n", "a.txt": "a\n"})
    second = tmp_path / "elsewhere" / "deeper" / "ctx"
    shutil.copytree(first, second, symlinks=True)
    os.chmod(second / "data", os.stat(first / "data").st_mode & 0o777)
    assert _hash(first) == _hash(second)


def test_the_hash_does_not_depend_on_the_caller_s_locale(tmp_path):
    """Names that sort differently under C and en_US hash the same under both."""
    names = ["B.txt", "a.txt", "_c.txt"]
    context = _context(tmp_path, "FROM scratch\nCOPY data /data\n",
                       {"data/" + n: n + "\n" for n in names})
    orders = [subprocess.run(["sort"], input="\n".join(names), capture_output=True, text=True,
                             env=dict(os.environ, LC_ALL=loc)).stdout.split() for loc in ("C", "en_US.utf8")]
    assert orders[0] != orders[1], "en_US.utf8 sorts these as C does here; this test examines nothing"
    assert _hash(context, dict(os.environ, LC_ALL="en_US.utf8")) == _hash(context, dict(os.environ, LC_ALL="C"))
    plain = {k: v for k, v in os.environ.items() if not k.startswith("LC_")}
    assert _hash(context, dict(plain, LANG="en_US.utf8")) == _hash(context, dict(plain, LANG="C"))


def test_a_parser_directive_moves_the_hash_and_a_blank_line_does_not(tmp_path):
    body = "FROM scratch\nCOPY a.txt /a\n"
    context = _context(tmp_path, body, {"a.txt": "a\n"})
    start = _hash(context)
    (context / "Dockerfile").write_text("\n\n" + body.replace("\n", "\n\n"), encoding="utf-8")
    assert _hash(context) == start
    for line in ("# syntax=docker/dockerfile:1", "# SYNTAX=docker/dockerfile:1", "#Syntax = docker/dockerfile:1",
                 "  # syntax=docker/dockerfile:1", "# Check=skip=all"):
        (context / "Dockerfile").write_text(line + "\n" + body, encoding="utf-8")
        assert _hash(context) != start, line


def test_an_add_of_a_url_is_hashed_as_text_and_not_read_from_disk(tmp_path):
    context = _context(tmp_path, "FROM scratch\nADD https://example.invalid/x.tgz /x\nCOPY a.txt /a\n",
                       {"a.txt": "a\n"})
    start = _hash(context)
    (context / "Dockerfile").write_text("FROM scratch\nADD https://example.invalid/y.tgz /x\nCOPY a.txt /a\n",
                                        encoding="utf-8")
    assert _hash(context) != start


def test_a_source_on_a_continued_line_is_read(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY a.txt \\\n     b.txt /d/\n", {"a.txt": "a\n", "b.txt": "b\n"})
    start = _hash(context)
    (context / "b.txt").write_text("changed\n", encoding="utf-8")
    assert _hash(context) != start


def test_a_glob_is_refused_even_when_a_file_bears_its_literal_name(tmp_path):
    """Docker expands `a*.txt` to every match; the hash would read only the
    one file whose name is the pattern itself."""
    context = _context(tmp_path, "FROM scratch\n", {n: "literal\n" for n in ("a*.txt", "a?.txt", "a[b].txt", "ab.txt")})
    for name in ("a*.txt", "a?.txt", "a[b].txt"):
        (context / "Dockerfile").write_text("FROM scratch\nCOPY %s /d/\n" % name, encoding="utf-8")
        assert "copies a glob (%s)" % name in _refusal(context / "Dockerfile")


@pytest.mark.parametrize("in_context", [False, True])
def test_a_glob_is_refused_whatever_the_caller_s_directory_holds(tmp_path, in_context):
    """The glob is not expanded against the directory the caller runs from,
    whether or not the build context also holds a match."""
    context = _context(tmp_path, "FROM scratch\nCOPY *.txt /d/\n",
                       {"a.txt": "a\n", **({"x.txt": "x\n"} if in_context else {})})
    caller = tmp_path / "caller"
    caller.mkdir()
    (caller / "x.txt").write_text("caller\n", encoding="utf-8")
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(context / "Dockerfile")],
                         capture_output=True, text=True, cwd=caller)
    assert out.returncode != 0 and out.stdout.strip() == "" and "copies a glob (*.txt)" in out.stderr, out


def test_a_check_directive_is_part_of_the_hash(tmp_path):
    """`# check=` is a parser directive, not a comment: it changes what the
    build checks, so changing it changes the hash."""
    context = _context(tmp_path, "# check=skip=JSONArgsRecommended\nFROM scratch\n", {})
    start = _hash(context)
    (context / "Dockerfile").write_text("# check=error=true\nFROM scratch\n", encoding="utf-8")
    assert _hash(context) != start


@pytest.mark.parametrize("instruction", ["ADD", "add", "copy", "Copy"])
def test_a_local_file_any_copy_instruction_brings_in_moves_the_hash(tmp_path, instruction):
    """Docker reads instructions without regard to case, and ADD of a local
    file copies it as COPY does."""
    context = _context(tmp_path, f"FROM scratch\n{instruction} notes.txt /n\n", {"notes.txt": "one\n"})
    start = _hash(context)
    (context / "notes.txt").write_text("two\n", encoding="utf-8")
    assert _hash(context) != start


@pytest.mark.parametrize("dockerfile", [
    "FROM scratch\nrun --mount=type=bind,source=notes,target=/n true\n",
    "FROM scratch\nRUN --mount=type=cache,target=/c true\nRUN --mount=type=bind,source=notes,target=/n true\n",
    "FROM scratch\nRUN --mount=type=cache,target=/c --mount=source=notes,target=/n true\n",
    "FROM scratch\nRUN \\\n    --mount=type=bind,source=notes,target=/n true\n",
    "FROM scratch\nRUN --mount=type=bind,source=notes,target=/n true \\\n",
])
def test_every_bind_mount_of_the_context_is_refused(tmp_path, dockerfile):
    """Lower case, a later mount on the line or in the file, a mount on a
    continued line, and a continuation at the end of the file."""
    context = _context(tmp_path, dockerfile, {"notes/a": "a\n"})
    assert "source=notes" in _refusal(context / "Dockerfile")


def test_a_commented_out_mount_and_a_here_string_are_not_refused(tmp_path):
    """Docker drops a comment line, including one inside a continued RUN."""
    context = _context(tmp_path, "FROM scratch\n# RUN --mount=type=bind,source=notes,target=/n true\n"
                                 "RUN \\\n# --mount=type=bind,source=notes,target=/n\n    true\n"
                                 "RUN cat <<< 'text' > /t\nCOPY a.txt /a\n", {"a.txt": "a\n"})
    assert len(_hash(context)) == 64


def test_a_name_holding_a_newline_is_read_whole(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY data /data\n", {"data/a\nb": "one\n", "data/a": "x\n"})
    start = _hash(context)
    (context / "data" / "a\nb").write_text("two\n", encoding="utf-8")
    assert _hash(context) != start


def test_a_dangling_link_in_a_copied_directory_is_read_by_its_target_text(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY data /data\n", {"data/a.txt": "a\n"})
    start = _hash(context)
    os.symlink("missing-one", context / "data" / "gone")
    linked = _hash(context)
    assert linked != start
    os.remove(context / "data" / "gone")
    os.symlink("missing-two", context / "data" / "gone")
    assert _hash(context) != linked


def test_the_caller_s_shell_options_are_left_as_they_were(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY a.txt /a\n", {"a.txt": "a\n"})
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", 'before=$-; . "$0"; recipe_hash "$1" >/dev/null; echo "$before $-"',
                          str(script), str(context / "Dockerfile")], capture_output=True, text=True, check=True)
    before, after = out.stdout.split()
    assert before == after and "f" not in after, out.stdout


def test_a_missing_dockerfile_is_refused(tmp_path):
    (tmp_path / "ctx").mkdir()
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(tmp_path / "ctx" / "Dockerfile")],
                         capture_output=True, text=True)
    assert out.returncode != 0 and out.stdout.strip() == "" and "no such Dockerfile" in out.stderr, out


def test_the_stamp_follows_the_group_bits_a_checkout_s_umask_writes(tmp_path):
    """Git records only the executable bit; the other bits come from the
    cloner's umask, and the stamp reads them, as SECURITY.md says."""
    context = _context(tmp_path, "FROM scratch\nCOPY a.txt /a\n", {"a.txt": "a\n"})
    os.chmod(context / "a.txt", 0o644)
    under_022 = _hash(context)
    os.chmod(context / "a.txt", 0o664)
    assert _hash(context) != under_022
    text = " ".join((REPO / "SECURITY.md").read_text(encoding="utf-8").split())
    assert "umask" in text and "the same file modes" in text


def _run(context, before="", dockerfile=None, after=""):
    script = REPO / "scripts" / "recipe_hash.sh"
    return subprocess.run(["bash", "-c", '. "$0"; %s\nrecipe_hash "$1"; rc=$?; %s\nexit $rc' % (before, after), str(script),
                           str(dockerfile or context / "Dockerfile")], capture_output=True, text=True, cwd=context.parent)


def test_the_caller_s_word_separators_do_not_change_what_is_read(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY a.txt /a\n", {"a.txt": "a\n"})
    assert _run(context, "IFS=$'\\n\\t'").stdout.strip() == _hash(context)


def test_the_caller_s_variables_are_left_as_they_were(tmp_path):
    context = _context(tmp_path, "FROM scratch\nCOPY a.txt /a\nRUN --mount=type=cache,target=/c true\n", {"a.txt": "a\n"})
    names = "line a e f i n src dir df args sources mount kv IFS"
    out = _run(context, "for v in %s; do declare -g $v=mine; done" % names,
               after="for v in %s; do [ \"${!v}\" = mine ] || echo changed $v; done" % names)
    assert out.returncode == 0 and "changed" not in out.stdout, out


def test_a_copy_with_no_destination_is_refused(tmp_path):
    out = _run(_context(tmp_path, "FROM scratch\nCOPY a.txt\n", {"a.txt": "a\n"}))
    assert out.returncode != 0 and out.stdout.strip() == "" and "without a source and a" in out.stderr, out


@pytest.mark.parametrize("line", ["ONBUILD COPY a.txt /b", "  onbuild add a.txt /b", "ONBUILD RUN true",
                                  "ONBUILD\\\n COPY a.txt /b", "RUN true \\\n  # a note\n  && true\nONBUILD RUN true",
                                  "RUN echo a\\\\\nONBUILD COPY a.txt /b", "\\\nONBUILD COPY a.txt /b", "ONBU\\\nILD COPY a.txt /b"])
def test_an_instruction_for_a_later_build_is_refused(tmp_path, line):
    out = _run(_context(tmp_path, "FROM scratch\nCOPY a.txt /a\n%s\n" % line, {"a.txt": "a\n"}))
    assert out.returncode != 0 and out.stdout.strip() == "" and "ONBUILD" in out.stderr, out


def test_a_continued_line_that_starts_with_onbuild_is_no_instruction(tmp_path):
    out = _run(_context(tmp_path, "FROM scratch\nRUN echo \\\n  # a note\n\n  onbuild done\nCOPY a.txt /a\n", {"a.txt": "a\n"}))
    assert out.returncode == 0 and out.stdout.strip(), out


@pytest.mark.parametrize("copy", ["RUN echo a\\\\\nCOPY a.txt /a", "CO\\\nPY a.txt /a", "COPY a.\\\ntxt /a", "COPY a.txt \\\n\n# a note\n /a"])
def test_a_line_is_continued_where_docker_continues_it(tmp_path, copy):
    """By one backslash at its end, not two, and with nothing put between its parts."""
    context = _context(tmp_path, "FROM scratch\n%s\n" % copy, {"a.txt": "a\n"})
    start = _hash(context)
    (context / "a.txt").write_text("b\n", encoding="utf-8")
    assert _hash(context) != start


def test_a_byte_order_mark_is_refused(tmp_path):
    out = _run(_context(tmp_path, "\ufeffFROM scratch\n", {}))
    assert out.returncode != 0 and out.stdout.strip() == "" and "byte order mark" in out.stderr, out


@pytest.mark.parametrize("above,refused", [("", False), ("#!/usr/bin/env x\n", False), ("# check=skip=all\n#!/x\n", True), ("# check=skip=all\n", False), ("# name=value\n", True), ("\n", True), ("# a note\n", True),
                                           ("FROM scratch\n", True)])
def test_a_directive_below_the_first_other_line_is_refused(tmp_path, above, refused):
    """Docker reads it as a comment there, so one hash for both would name two recipes."""
    out = _run(_context(tmp_path, above + "# Syntax=docker/dockerfile:1\nFROM scratch\nCOPY a.txt /a\n", {"a.txt": "a\n"}))
    assert (out.returncode != 0) is refused and (out.stdout.strip() == "") is refused, out


def test_the_hash_does_not_depend_on_how_the_context_is_named_or_where_it_is(tmp_path):
    files = {"a.txt": "a\n", "d/b.txt": "b\n", "Dockerfile.dockerignore": "b\n"}
    (tmp_path / "plain").mkdir()
    (tmp_path / "a[b]*c").mkdir()
    plain = _context(tmp_path / "plain", "FROM scratch\nCOPY a.txt d /a/\n", files)
    odd = _context(tmp_path / "a[b]*c", "FROM scratch\nCOPY a.txt d /a/\n", files)
    for context in (plain, odd):
        (context / "d" / "link").symlink_to("b.txt")
    named = [_run(plain), _run(plain, dockerfile=plain.name + "/Dockerfile"), _run(odd)]
    assert len({r.stdout.strip() for r in named}) == 1 and all(r.returncode == 0 for r in named), named


@pytest.mark.parametrize("line, said", [("RUN cat > /x <<EOF\n#a\nEOF", "<<"), ("ONBUILD RUN true", "ONBUILD"),
                                        ("RUN --mount=target=/n true", "--mount"), ("COPY gone.txt /b", "gone.txt")])
def test_a_long_dockerfile_is_refused_as_a_short_one_is_whatever_options_the_caller_set(tmp_path, line, said):
    """The line that is refused comes first, so a search that stops at it
    leaves the rest unwritten."""
    context = _context(tmp_path, "FROM scratch\n%s\n%s" % (line, "RUN echo a long line of nothing at all\n" * 4000), {})
    script = REPO / "scripts" / "recipe_hash.sh"
    for e in ("", "", "e"):
        out = subprocess.run(["bash", "-c", 'set -%suo pipefail; . "$0"; recipe_hash "$1"' % e, str(script), str(context / "Dockerfile")],
                             capture_output=True, text=True)
        assert out.returncode != 0 and out.stdout == "" and said in out.stderr, out


@pytest.mark.parametrize("tool", ["awk", "grep", "sed", "find", "sort", "stat", "sha256sum", "dirname", "readlink", "stat of a file"])
def test_a_tool_that_fails_gives_no_hash(tmp_path, tool):
    context = _context(tmp_path, "FROM scratch\nCOPY a.txt d /a/\n", {"a.txt": "a\n", "d/b.txt": "b\n"})
    (context / "d" / "link").symlink_to("b.txt")
    if tool == "stat of a file":        # a folder's own read would fail first
        tool = "stat"
        (context / "Dockerfile").write_text("FROM scratch\nCOPY a.txt /a\n", encoding="utf-8")
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / tool).write_text("#!/bin/bash\nexit 3\n", encoding="utf-8")
    os.chmod(stub / tool, 0o755)
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(context / "Dockerfile")],
                         capture_output=True, text=True, env=dict(os.environ, PATH="%s:%s" % (stub, os.environ["PATH"])))
    assert out.returncode != 0 and out.stdout == "", out


@pytest.mark.parametrize("body", ["", "# only a comment\n\n"])
def test_a_dockerfile_with_no_instruction_is_refused(tmp_path, body):
    assert "no instruction" in _refusal(_context(tmp_path, body, {}) / "Dockerfile")


@pytest.mark.parametrize("line", ["COPY --from= gone.txt /x", 'COPY --from="" gone.txt /x', "COPY gone.txt --from=q /x",
                                  "COPY x://gone.txt /x", "COPY https://gone.txt /x", "\u00a0COPY gone.txt /x", "\u2003COPY gone.txt /x",
                                  "RUN --mount='target=/m,from=' ls", "RUN --network=none --mount=target=/m ls"])
def test_an_unusual_spelling_that_reads_the_context_is_refused(tmp_path, line):
    _refusal(_context(tmp_path, "FROM scratch\n%s\n" % line, {}) / "Dockerfile")


@pytest.mark.parametrize("line", ["RUN echo --mount=target=/m", "ADD git@example.com:o/r.git /x", "ADD git@example.com:o/r.git#main:sub /x", "ADD me_2@example.com:r /x", "ADD my-user@example.com:r /x",
                                  "RUN \u00f1andu --version", "RUN \u00e9cho hi", "RUN \u200bx",
                                  "COPY --chown=1:1 --from=q gone.txt /x", "COPY --from=q --exclude=a gone.txt /x"])
def test_text_that_reads_no_context_file_is_hashed(tmp_path, line):
    _hash(_context(tmp_path, "FROM scratch\n%s\n" % line, {}))


@pytest.mark.parametrize("call, line", [("syntax", "# syntax=other/frontend"), ("more", "ONBUILD RUN true")])
def test_each_call_of_a_tool_is_read_for_its_failure(tmp_path, call, line):
    """The directive check is one awk call and the joining another: either
    failing alone is refused, whatever it printed first."""
    context = _context(tmp_path, "FROM scratch\n%s\nCOPY a.txt /a\n" % line, {"a.txt": "a\n"})
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "awk").write_text('#!/bin/bash\n[[ "$1" == *%s* ]] && { %s; exit 2; }\nexec /usr/bin/awk "$@"\n'
                             % (call, "echo FROM scratch" if call == "more" else "true"), encoding="utf-8")
    os.chmod(stub / "awk", 0o755)
    script = REPO / "scripts" / "recipe_hash.sh"
    out = subprocess.run(["bash", "-c", '. "$0"; recipe_hash "$1"', str(script), str(context / "Dockerfile")],
                         capture_output=True, text=True, env=dict(os.environ, PATH="%s:%s" % (stub, os.environ["PATH"])))
    assert out.returncode != 0 and out.stdout == "", out


@pytest.mark.parametrize("line, said", [
    ("COPY\fgone.txt a.txt /x", "control character on line 2"), ("COPY\vgone.txt a.txt /x", "control character"),
    ("RUN true \\\f\nCOPY gone.txt /x", "control character"), ("COPY ../ctx/a.txt /x", "variable or .."),
    ("COPY d/../a.txt /x", "variable or .."), ("COPY $V /x", "variable or .."), ("COPY ${V}.txt /x", "variable or .."),
    ("RUN --mount=type=$T,target=/m ls", "variable"),
    ("COPY\ra.txt d/b.txt /x/", "control character"), ("RUN\r--mount=target=/m ls", "control character"),
    ('RUN --mount=type=cache,target="/my cache" --mount=target=/m ls', "plain form"),
    ("RUN --mount=type=b\\ind,target=/m ls", "plain form"), ("RUN --mo\\unt=target=/m ls", "plain form"),
    ("RUN --mount='type=cache',target=/m ls", "plain form"), ("RUN -- --mount=target=/m ls", "plain form"),
    ("COPY -- --from=q a.txt /x/", "plain form"), ('COPY --from="q" a.txt /x/', "plain form"),
    ("COPY --fr\\om=q a.txt /x/", "plain form"), ("COPY --from=$Q a.txt /x/", "plain form"),
    ("ADD s://../a.txt /x", "variable or .."), ("ADD s://$V /x", "variable or .."), ("ADD s://a.txt /x", "not on disk"),
    ("RUN \u00a0--mount=target=/m ls", "outside ASCII"), ("RUN \u00a0 --mount=target=/m ls", "outside ASCII"),
    ("RUN --network=none \u2003 --mount=target=/m ls", "outside ASCII"), ("ADD git@d/x:y /x", "not on disk"),
    ("ADD git@x_y:z /x", "not on disk"), ("ADD git@:z /x", "not on disk"), ("RUN \u3000--mount=target=/m ls", "outside ASCII"),
    ("RUN \u2028 --mount=target=/m ls", "outside ASCII"), ("RUN \u0085 --mount=target=/m ls", "outside ASCII"),
    ("ADD x/git@example.com:r /x", "not on disk"), ("ADD x/https://h/a /x", "not on disk"),
    ("RUN echo $((1 <<true ))\n# one\ntrue", "heredoc"), ("RUN echo $(( 1<<2 ))\n# one\n2", "heredoc"),
    ("RUN echo $((1<< 2))", "heredoc"),
    ('RUN cat > /f "$((" <<EOF; : "))"\n# one\nEOF', "heredoc")])
def test_a_dockerfile_whose_inputs_cannot_be_read_from_it_is_refused(tmp_path, line, said):
    context = _context(tmp_path, "FROM scratch\n%s\n" % line, {"a.txt": "a\n", "d/b.txt": "b\n"})
    assert said in _refusal(context / "Dockerfile")


@pytest.mark.parametrize("blank", [chr(c) for c in (0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000)], ids=ascii)
def test_every_blank_docker_splits_on_is_refused_before_a_flag(tmp_path, blank):
    context = _context(tmp_path, "FROM scratch\nRUN %s--mount=target=/m ls\n" % blank, {})
    assert "outside ASCII" in _refusal(context / "Dockerfile")


@pytest.mark.parametrize("mark", [chr(c) for c in (0x84, 0xA1, 0x167F, 0x1681, 0x180E, 0x200B, 0x2027, 0x202A, 0x2060, 0x3001, 0xFEFF)], ids=ascii)
def test_a_character_docker_does_not_split_on_is_part_of_the_command(tmp_path, mark):
    assert _hash(_context(tmp_path, "FROM scratch\nRUN %s--mount=target=/m ls\n" % mark, {}))


@pytest.mark.parametrize("line", ["# escape=\\", "# escape = how a line goes on", "RUN echo $(( X << 2 ))",
                                  "COPY a..txt /x", "RUN echo $V --mount=type=$T", "RUN echo $((1<<2)) $((3 << 4 << 1))",
                                  "ADD https://x.example/$V/z /x", "ADD https://x.example/a/../z /x",
                                  "COPY --chown=$U:$U --chmod=u+x,g-w --link a..txt /x",
                                  "ADD --checksum=sha256:00 https://x.example/z /x", "ADD http://x.example/z /x",
                                  "ADD --keep-git-dir=true https://x.example/o/r.git#v1 /x", "ADD git://x.example/r /x",
                                  "ADD ssh://git@x.example/r /x", "COPY --chown=10%1:10 a..txt /x",
                                  "RUN --mount=type=cache,target=/root/.cache/~pip true",
                                  "RUN --network=none --security=sandbox --mount=type=cache,target=/c true"])
def test_a_line_that_changes_nothing_the_stamp_reads_is_not_refused(tmp_path, line):
    _hash(_context(tmp_path, "%s\nFROM scratch\n" % line if line == "# escape=\\" else "FROM scratch\n%s\n" % line,
                   {"a..txt": "a\n"}))


def test_a_dockerfile_that_copies_nothing_is_hashed_or_refused_with_a_reason(tmp_path):
    context = _context(tmp_path, "FROM scratch\nUSER 1\n", {})
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "sha256sum").write_text("#!/bin/bash\nexit 3\n", encoding="utf-8")
    os.chmod(stub / "sha256sum", 0o755)
    command = ["bash", "-c", 'set -e; . "$0"; recipe_hash "$1"', str(REPO / "scripts" / "recipe_hash.sh"), str(context / "Dockerfile")]
    good = subprocess.run(command, capture_output=True, text=True)
    assert good.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}\n", good.stdout), good
    bad = subprocess.run(command, capture_output=True, text=True, env=dict(os.environ, PATH="%s:%s" % (stub, os.environ["PATH"])))
    assert bad.returncode != 0 and bad.stdout == "" and "could not be computed" in bad.stderr, bad
