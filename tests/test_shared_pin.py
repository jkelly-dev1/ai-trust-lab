"""The page's menu and the gate's corpus come from one commit.

services/edge/Dockerfile builds the menu from prompt-injection-benchmark and
services/layers/Dockerfile runs the gate on it. Each Dockerfile names the
repository and the commit it clones in two build arguments, and the two files
must agree on both, or the page offers payloads the gate does not screen
against.
"""
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SHARED = ("services/edge/Dockerfile", "services/layers/Dockerfile")


def _args(rel):
    text = (REPO / rel).read_text(encoding="utf-8")
    pairs = re.findall(r"^\s*ARG\s+(SERVICE_REPO|SERVICE_REF)\b=?(\S*)\s*$", text, re.M | re.I)
    # One declaration of each, so the value compared is the one the clone uses.
    assert sorted(k for k, _ in pairs) == ["SERVICE_REF", "SERVICE_REPO"], (
        f"{rel} declares {[k for k, _ in pairs]}: each pin must be declared exactly once")
    found = dict(pairs)
    assert set(found) == {"SERVICE_REPO", "SERVICE_REF"}, (
        f"{rel} no longer declares SERVICE_REPO and SERVICE_REF in a form this "
        f"test can read, so the pins were not compared")
    return found


@pytest.mark.parametrize("key", ["SERVICE_REPO", "SERVICE_REF"])
def test_the_edge_and_layers_clone_the_same_benchmark(key):
    edge, layers = (_args(rel)[key] for rel in SHARED)
    assert edge == layers, f"{key}: edge clones {edge}, layers clones {layers}"


def test_the_shared_ref_is_a_full_commit_sha():
    ref = _args(SHARED[0])["SERVICE_REF"]
    assert re.fullmatch(r"[0-9a-f]{40}", ref), f"SERVICE_REF {ref!r} is not a 40-character SHA"


@pytest.mark.parametrize("rel", SHARED)
def test_the_clone_checks_out_the_pinned_ref(rel):
    text = (REPO / rel).read_text(encoding="utf-8")
    assert re.search(r'^\s*RUN git clone [^\n#]*"\$SERVICE_REPO"', text, re.M), f"{rel} does not clone $SERVICE_REPO"
    assert re.search(r'^\s*(?:RUN\s+|&&\s*)git checkout [^\n#]*"\$SERVICE_REF"', text, re.M), (
        f"{rel} does not check out $SERVICE_REF")
