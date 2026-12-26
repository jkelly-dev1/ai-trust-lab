"""A service whose process is Python or Node runs under an init, so a stop is prompt.

A Python or Node process as PID 1 has no handler for SIGTERM unless the
program installs one, and PID 1 ignores a signal it does not handle, so
`docker compose stop` would wait out the grace period and kill it. compose's
`init: true` puts an init in front that passes the signal on. The edge runs
nginx, which handles SIGTERM itself.
"""
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


#: The services whose process is Python: the four gates.
PYTHON_SERVICES = {"permissions", "tool-integrity", "layers", "egress"}


def _commands():
    """Each service's ENTRYPOINT and CMD, from its Dockerfile, as the argv the
    container starts; [] for one that runs its base image's own command, which
    is then not a Python image."""
    out = {}
    for dockerfile in sorted((REPO / "services").glob("*/Dockerfile")):
        # Continuation lines joined first, so a HEALTHCHECK's CMD stays part of it.
        text = re.sub(r"\\\n", " ", dockerfile.read_text(encoding="utf-8"))
        lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
        argv = []
        for keyword in ("ENTRYPOINT", "CMD"):
            found = [l for l in lines if re.match(rf"^\s*{keyword}\s", l, re.I)]
            if found:
                form = found[-1].split(None, 1)[1]
                assert form.startswith("["), f"{dockerfile}: {keyword} in shell form is not read"
                argv += json.loads(form)
        if not argv:
            final = [l for l in lines if l.upper().startswith("FROM ")][-1]
            assert "python" not in final.lower(), final
        out[dockerfile.parent.name] = argv
    return out


def _is_python(argv):
    return bool(argv) and re.fullmatch(r"python[0-9.]*", Path(argv[0]).name) is not None


def _block(service):
    text = (REPO / "compose.yml").read_text(encoding="utf-8")
    m = re.search(r"^  %s:\n((?:    .*\n|\s*\n|\s*#.*\n)+)" % re.escape(service), text, re.M)
    assert m, "compose.yml has no service %s" % service
    return m.group(1)


def test_every_python_service_runs_under_an_init():
    commands = _commands()
    assert set(commands) == set(re.findall(r"^  ([\w-]+):\n    build:", (REPO / "compose.yml").read_text(
        encoding="utf-8"), re.M)), commands
    services = [name for name, cmd in commands.items() if _is_python(cmd)]
    assert set(services) == PYTHON_SERVICES, commands
    for service in services:
        assert re.search(r"^    init:\s*true\b", _block(service), re.M), service


def _is_node(argv):
    return bool(argv) and re.fullmatch(r"node[0-9.]*", Path(argv[0]).name) is not None


def test_the_node_service_runs_under_an_init():
    commands = _commands()
    services = [name for name, cmd in commands.items() if _is_node(cmd)]
    assert services == ["front-door"], commands
    assert re.search(r"^    init:\s*true\b", _block("front-door"), re.M), "front-door"
