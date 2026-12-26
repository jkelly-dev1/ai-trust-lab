"""tests/requirements.txt pins pytest and every package pytest installs on the
interpreter and platform that run this test.

Read against pytest's own declared dependencies in the running virtualenv, so
a requirement pytest gains is a missing pin here. A requirement whose marker
names another interpreter or platform is not read.
"""
import importlib.metadata
import re
from pathlib import Path

REQUIREMENTS = Path(__file__).resolve().parent / "requirements.txt"


def _pins():
    lines = [l.strip() for l in REQUIREMENTS.read_text(encoding="utf-8").splitlines()]
    pins = [l for l in lines if l and not l.startswith("#")]
    for pin in pins:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][\w.]*", pin), f"{pin!r} is not an exact pin"
    return {re.split("==", p)[0].lower(): p.split("==")[1] for p in pins}


def test_pytest_and_each_package_it_requires_is_pinned_exactly():
    pins = _pins()
    needed = {"pytest"}
    from packaging.requirements import Requirement
    for text in importlib.metadata.requires("pytest") or []:
        req = Requirement(text)
        # A requirement whose marker holds here, with no extra asked for.
        if req.marker is None or req.marker.evaluate({"extra": ""}):
            needed.add(req.name.lower())
    assert needed <= set(pins), f"not pinned: {sorted(needed - set(pins))}"
    for name, version in pins.items():
        assert importlib.metadata.version(name) == version, (name, version)
