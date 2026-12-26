"""scripts/build.sh builds only what its recipe stamp describes.

The stamp is the hash of services/<svc>/Dockerfile and what it copies, so the
script refuses a service whose resolved compose build block is anything but
that directory and that Dockerfile. Run against a stub `docker` on PATH that
answers `compose config` from a file and records each build.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
#: The caller's environment without the platform the script refuses.
CALLER = {k: v for k, v in os.environ.items() if k != "DOCKER_DEFAULT_PLATFORM"}

STUB = r"""#!/usr/bin/env bash
case "$1 $2" in
  "compose config")
    if [ "${3:-}" = --environment ]; then
      [ -z "${STUB_ENVIRONMENT_FAILS:-}" ] || exit 1
      # The shell's variables and those of the .env file, one to a line, as compose prints them.
      env; [ ! -f .env ] || cat .env
    else cat "$STUB_CONFIG"; fi ;;
  "compose build")
    echo "$@" >> "$STUB_LOG"
    for a in "$@"; do case "$a" in RECIPE_SHA=*) echo "${a#RECIPE_SHA=}" > "$STUB_LABEL" ;; esac; done
    [ -z "${STUB_BUILD_FAILS:-}" ] ;;
  "image inspect")
    case "$3" in ai-trust-lab/?*:?*) ;; *) echo "stub docker: inspect of image '$3'" >&2; exit 2 ;; esac
    [ "$4" = "--format" ] && [ "$5" = '{{index .Config.Labels "org.atl.recipe"}}' ] \
      || { echo "stub docker: inspect with ${4:-} ${5:-}" >&2; exit 2; }
    if [ -n "${STUB_OTHER_LABEL:-}" ]; then echo "$STUB_OTHER_LABEL"; else cat "$STUB_LABEL"; fi ;;
  *) echo "stub docker: unexpected $*" >&2; exit 2 ;;
esac
"""


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "repo"
    (root / "services").mkdir(parents=True)
    shutil.copytree(REPO / "scripts", root / "scripts")
    shutil.copy(REPO / "compose.yml", root / "compose.yml")
    shutil.copytree(REPO / "services" / "egress", root / "services" / "egress",
                    ignore=shutil.ignore_patterns("__pycache__"))
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "docker").write_text(STUB, encoding="utf-8")
    os.chmod(stub / "docker", 0o755)
    return root, tmp_path


def _run(root, tmp_path, build, service="egress", service_settings=None, script=None, cwd=None, **extra_env):
    config = {"services": {service: {"build": build, **(service_settings or {})}}}
    (tmp_path / "config.json").write_text(json.dumps(config), encoding="utf-8")
    env = dict(CALLER, PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
               STUB_CONFIG=str(tmp_path / "config.json"), STUB_LOG=str(tmp_path / "builds.log"),
               STUB_LABEL=str(tmp_path / "label"), **extra_env)
    out = subprocess.run(["bash", script or str(root / "scripts" / "build.sh"), service],
                         capture_output=True, text=True, env=env, cwd=cwd or tmp_path)
    log = tmp_path / "builds.log"
    return out, log.read_text(encoding="utf-8") if log.exists() else ""


def test_the_build_block_compose_names_is_built_and_verified(tree):
    root, tmp_path = tree
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"})
    assert out.returncode == 0, out.stdout + out.stderr
    assert "each VERIFIED" in out.stdout and "compose build --no-cache --build-arg RECIPE_SHA=" in log


def test_a_caller_s_cdpath_does_not_choose_what_is_built(tree):
    """Run by its relative path, with CDPATH naming a directory that holds a
    scripts/ of its own, the script builds the tree it stands in."""
    root, tmp_path = tree
    (tmp_path / "elsewhere" / "scripts").mkdir(parents=True)
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"},
                    script="scripts/build.sh", cwd=root, CDPATH=str(tmp_path / "elsewhere"))
    assert out.returncode == 0 and "each VERIFIED" in out.stdout and log, out.stdout + out.stderr


@pytest.mark.parametrize("extra", [
    {"args": {"SERVICE_REF": "0" * 40}},
    {"target": "source"},
    {"dockerfile": "Dockerfile.other"},
    {"context": "/elsewhere"},
])
def test_a_build_block_the_stamp_does_not_describe_is_refused_before_any_build(tree, extra):
    root, tmp_path = tree
    build = {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile", **extra}
    out, log = _run(root, tmp_path, build)
    assert out.returncode == 1
    assert "the recipe stamp would not describe that image" in out.stdout
    assert log == "", "a build ran"


def test_an_image_whose_label_is_not_its_recipe_is_reported_incomplete(tree):
    root, tmp_path = tree
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"},
                    STUB_OTHER_LABEL="0" * 64)
    assert out.returncode == 1 and "VERIFIED" not in out.stdout
    assert "INCOMPLETE -- at least one image is not stamped with its recipe." in out.stdout
    assert "its org.atl.recipe label is '" + "0" * 64 + "'" in out.stdout


def test_a_service_compose_gives_no_image_tag_is_not_reported_verified(tree):
    root, tmp_path = tree
    compose = root / "compose.yml"
    compose.write_text(compose.read_text(encoding="utf-8").replace("image: ai-trust-lab/egress:", "image: other/egress:"),
                       encoding="utf-8")
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"})
    assert out.returncode == 1 and "VERIFIED" not in out.stdout, out.stdout
    assert "its org.atl.recipe label is 'missing'" in out.stdout, out.stdout


def test_with_no_arguments_and_no_image_in_compose_nothing_is_built_or_verified(tree):
    root, tmp_path = tree
    compose = root / "compose.yml"
    compose.write_text(compose.read_text(encoding="utf-8").replace("image: ai-trust-lab/", "image: other/"),
                       encoding="utf-8")
    (tmp_path / "config.json").write_text(json.dumps({"services": {}}), encoding="utf-8")
    env = dict(CALLER, PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
               STUB_CONFIG=str(tmp_path / "config.json"), STUB_LOG=str(tmp_path / "builds.log"),
               STUB_LABEL=str(tmp_path / "label"))
    out = subprocess.run(["bash", str(root / "scripts" / "build.sh")], capture_output=True, text=True,
                         env=env, cwd=tmp_path)
    assert out.returncode == 1 and "no ai-trust-lab images found in compose.yml" in out.stdout, out.stdout
    assert "VERIFIED" not in out.stdout and not (tmp_path / "builds.log").exists()


def test_a_service_with_no_dockerfile_is_refused_before_any_build(tree):
    root, tmp_path = tree
    (root / "services" / "ghost").mkdir()
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "ghost"), "dockerfile": "Dockerfile"},
                    service="ghost")
    assert out.returncode == 1 and "no Dockerfile at services/ghost/Dockerfile" in out.stdout
    assert log == ""


def test_a_failed_build_is_reported_even_when_the_old_image_carries_the_recipe(tree):
    """The stub writes the matching label and then fails, as a failed build
    leaves the previous image of the tag, stamped with the same recipe."""
    root, tmp_path = tree
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"},
                    STUB_BUILD_FAILS="1")
    assert out.returncode == 1 and "VERIFIED" not in out.stdout
    assert "ERR   egress failed to build" in out.stdout
    assert "INCOMPLETE -- at least one image did not build." in out.stdout


def test_with_no_arguments_every_service_compose_names_is_built(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(REPO / "scripts", root / "scripts")
    shutil.copy(REPO / "compose.yml", root / "compose.yml")
    shutil.copytree(REPO / "services", root / "services", ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "docker").write_text(STUB, encoding="utf-8")
    os.chmod(tmp_path / "bin" / "docker", 0o755)
    names = sorted(p.parent.name for p in (REPO / "services").glob("*/Dockerfile"))
    config = {"services": {n: {"build": {"context": str(root / "services" / n), "dockerfile": "Dockerfile"}}
                           for n in names}}
    (tmp_path / "config.json").write_text(json.dumps(config), encoding="utf-8")
    env = dict(CALLER, PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
               STUB_CONFIG=str(tmp_path / "config.json"), STUB_LOG=str(tmp_path / "builds.log"),
               STUB_LABEL=str(tmp_path / "label"), STUB_OTHER_LABEL="")
    out = subprocess.run(["bash", str(root / "scripts" / "build.sh")], capture_output=True, text=True,
                         env=env, cwd=tmp_path)
    log = (tmp_path / "builds.log").read_text(encoding="utf-8")
    built = sorted(line.split()[-1] for line in log.split("\n") if line)
    assert len(names) == 6 and built == names, (built, out.stdout)


def test_a_recipe_that_cannot_be_hashed_again_is_not_reported_verified(tree):
    """The build removes a copied file, so the hash to verify against cannot be taken."""
    root, tmp_path = tree
    stub = tmp_path / "bin" / "docker"
    stub.write_text(stub.read_text(encoding="utf-8").replace(
        'echo "$@" >> "$STUB_LOG"', 'echo "$@" >> "$STUB_LOG"; rm -f "$STUB_REMOVES"'), encoding="utf-8")
    out, log = _run(root, tmp_path, {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"},
                    STUB_REMOVES=str(root / "services" / "egress" / "wrapper.py"))
    assert log and out.returncode == 1 and "VERIFIED" not in out.stdout, out.stdout
    assert "could not recompute its recipe hash to verify against" in out.stdout


def test_a_platform_the_stamp_does_not_name_is_refused_before_any_build(tree):
    root, tmp_path = tree
    build = {"context": str(root / "services" / "egress"), "dockerfile": "Dockerfile"}
    out, log = _run(root, tmp_path, build, DOCKER_DEFAULT_PLATFORM="linux/arm64")
    assert out.returncode == 1 and "DOCKER_DEFAULT_PLATFORM is set" in out.stdout and log == "", out
    out, log = _run(root, tmp_path, build, STUB_ENVIRONMENT_FAILS="1")
    assert out.returncode == 1 and "the platform cannot be read" in out.stdout and log == "", out
    (root / ".env").write_text("ATL_PORT=18080\nDOCKER_DEFAULT_PLATFORM=linux/arm64\n", encoding="utf-8")
    out, log = _run(root, tmp_path, build)
    assert out.returncode == 1 and "DOCKER_DEFAULT_PLATFORM is set" in out.stdout and log == "", out
    (root / ".env").write_text("DOCKER_DEFAULT_PLATFORM=\nATL_PORT=1\n", encoding="utf-8")
    out, log = _run(root, tmp_path, build)
    assert out.returncode == 0 and "compose build" in log, out
    (root / ".env").unlink()
    (tmp_path / "builds.log").unlink()
    out, log = _run(root, tmp_path, build, service_settings={"platform": "linux/arm64"})
    assert out.returncode == 1 and "compose sets a platform" in out.stdout and log == "", out
