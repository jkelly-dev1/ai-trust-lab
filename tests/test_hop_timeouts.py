"""Each hop waits longer for its next hop than that hop waits for its own.

A hop that gave up while the hop below it was still working would answer its
caller with no verdict for a turn the inner hops ran. Nested waits mean the
innermost hop that is still waiting gives up first, and every hop above it
has time left to answer.
"""
import re
from pathlib import Path

from test_containment import _uncommented

REPO = Path(__file__).resolve().parents[1]

#: The least time a hop keeps after the hop it calls has given up, for its
#: own work on the way back.
MARGIN_SECONDS = 5


def _services():
    text = (REPO / "compose.yml").read_text(encoding="utf-8")
    blocks = re.findall(r"^  ([\w-]+):\n((?:    .*\n|\s*\n|\s*#.*\n)+)", text, re.M)
    out = {}
    for name, body in blocks:
        url = re.search(r'^      NEXT_HOP_URL: "http://([\w-]+):', body, re.M)
        wait = re.search(r'^      HOP_TIMEOUT_SECONDS: "(\d+)"', body, re.M)
        out[name] = (url.group(1) if url else None, int(wait.group(1)) if wait else None)
    return out


def _chain():
    """The hops in the order a request passes them, from the edge's upstream."""
    nginx = (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8")
    first = re.search(r"upstream chain \{ zone chain \d+k; server ([\w-]+):\d+ resolve; \}", nginx)
    assert first, "nginx.conf names no upstream chain"
    services = _services()
    chain, hop = [], first.group(1)
    while hop is not None:
        assert hop in services and hop not in chain, (hop, chain)
        chain.append(hop)
        hop = services[hop][0]
    return chain, services


def test_the_chain_runs_from_the_edge_through_four_gates_to_the_front_door():
    chain, _ = _chain()
    assert chain == ["permissions", "tool-integrity", "layers", "egress", "front-door"], chain


def test_each_hop_waits_longer_than_the_hop_it_calls():
    chain, services = _chain()
    gates = chain[:-1]
    waits = [services[g][1] for g in gates]
    assert None not in waits, dict(zip(gates, waits))
    for outer, inner in zip(gates, gates[1:]):
        assert services[outer][1] >= services[inner][1] + MARGIN_SECONDS, (
            "%s waits %s s for %s, which waits %s s for its own next hop"
            % (outer, services[outer][1], inner, services[inner][1]))


def test_the_edge_waits_longer_than_the_first_hop():
    chain, services = _chain()
    nginx = (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8")
    reads = [int(n) for n in re.findall(r"^\s*proxy_read_timeout (\d+)s;", nginx, re.M)]
    assert reads, "nginx.conf sets no proxy_read_timeout"
    assert min(reads) >= services[chain[0]][1] + MARGIN_SECONDS, (reads, services[chain[0]])


def test_each_gate_waits_by_default_what_compose_sets():
    """A gate started without compose keeps the same nesting."""
    _, services = _chain()
    for gate in ("permissions", "tool-integrity", "layers", "egress"):
        text = (REPO / "services" / gate / "wrapper.py").read_text(encoding="utf-8")
        m = re.search(r'^TIMEOUT = float\(os\.environ\.get\("HOP_TIMEOUT_SECONDS", "(\d+)"\)\)$', text, re.M)
        assert m, gate
        assert int(m.group(1)) == services[gate][1], (gate, m.group(1), services[gate][1])
    egress = (REPO / "services" / "egress" / "wrapper.py").read_text(encoding="utf-8")
    m = re.search(r'^SCREEN_SECONDS = float\(os\.environ\.get\("SCREEN_SECONDS", "(\d+)"\)\)$', egress, re.M)
    composed = re.search(r'^  egress:\n(?:    .*\n|\s*\n|\s*#.*\n)*?      SCREEN_SECONDS: "(\d+)"',
                         (REPO / "compose.yml").read_text(encoding="utf-8"), re.M)
    assert m and composed and m.group(1) == composed.group(1), (m and m.group(1), composed and composed.group(1))


def test_the_edge_asks_compose_for_the_first_hop_again_every_ten_seconds():
    nginx = (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8")
    code = _uncommented(nginx)
    resolvers = re.findall(r"^\s*resolver\s+([^;]*);", code, re.M)
    assert resolvers == ["127.0.0.11 valid=10s ipv6=off"], resolvers
    assert re.search(r"server permissions:3000 resolve;", code)


def test_the_front_door_ends_a_run_before_egress_stops_waiting_for_it():
    text = (REPO / "compose.yml").read_text(encoding="utf-8")
    block = re.search(r"^  front-door:\n((?:    .*\n|\s*\n|\s*#.*\n)+)", text, re.M).group(1)
    run_ms = int(re.search(r'^      REQUEST_TIMEOUT_MS: "(\d+)"', block, re.M).group(1))
    egress_wait = _services()["egress"][1]
    assert run_ms / 1000 + MARGIN_SECONDS <= egress_wait, (run_ms, egress_wait)


def test_egress_screens_and_waits_for_the_front_door_inside_its_own_wait():
    text = (REPO / "compose.yml").read_text(encoding="utf-8")
    front = re.search(r"^  front-door:\n((?:    .*\n|\s*\n|\s*#.*\n)+)", text, re.M).group(1)
    egress = re.search(r"^  egress:\n((?:    .*\n|\s*\n|\s*#.*\n)+)", text, re.M).group(1)
    run_s = int(re.search(r'^      REQUEST_TIMEOUT_MS: "(\d+)"', front, re.M).group(1)) / 1000
    screen_s = float(re.search(r'^      SCREEN_SECONDS: "(\d+)"', egress, re.M).group(1))
    assert screen_s + run_s + MARGIN_SECONDS <= _services()["egress"][1], (screen_s, run_s)
