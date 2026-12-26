"""Each service waits, healthy, for the one service it sends to.

compose.yml's depends_on follows the wire: a hop that waited on any other
service would start beside the one it calls, and a request in that window
would get a bare 502. The hop each service calls is read from its
NEXT_HOP_URL, and for the edge from the upstream nginx.conf proxies to.
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _services():
    """service -> (the host it sends to, {dependency: condition})."""
    out, service, in_deps, dep = {}, None, False, None
    for line in (REPO / "compose.yml").read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#") or not line.strip():
            continue
        m = re.match(r"^  ([a-z-]+):\s*$", line)
        if m:
            service, in_deps = m.group(1), False
            out[service] = [None, {}]
            continue
        if service is None:
            continue
        if re.match(r"^    depends_on:\s*$", line):
            in_deps = True
            continue
        if in_deps:
            m = re.match(r"^      ([a-z-]+):\s*$", line)
            if m:
                dep = m.group(1)
                out[service][1][dep] = None
                continue
            m = re.match(r"^        condition:\s*(\S+)\s*$", line)
            if m and dep:
                out[service][1][dep] = m.group(1)
                continue
            if not line.startswith("      "):
                in_deps = False
        m = re.search(r'NEXT_HOP_URL: "http://([a-z-]+):', line)
        if m:
            out[service][0] = m.group(1)
    return out


def test_every_hop_waits_healthy_for_the_hop_it_calls():
    services = _services()
    nginx = re.sub(r"#[^\n]*", "", (REPO / "services" / "edge" / "nginx.conf").read_text(encoding="utf-8"))
    # The upstream the run route proxies to, which need not be the first one defined.
    block = re.search(r"(?m)^\s*location\s*=\s*/v1/act\s*\{(.*?)\n    \}", nginx, re.S)
    route = block and re.search(r"\bproxy_pass\s+http://(\w+)\s*;", block.group(1))
    assert route, "the /v1/act location proxies to no upstream; THE EDGE WAS NOT CHECKED"
    upstream = re.search(r"upstream\s+" + route.group(1) + r"\s*\{\s*(?:zone\s+\w+\s+\w+;\s*)?"
                         r"server\s+([a-z-]+):\d+\b[^;]*;", nginx)
    assert upstream, f"nginx.conf defines no upstream {route.group(1)}; THE EDGE WAS NOT CHECKED"
    services.setdefault("edge", [None, {}])[0] = upstream.group(1)
    calling = {name: v for name, v in services.items() if v[0]}
    assert len(calling) >= 5, f"only {sorted(calling)} name a next hop; THE ORDER WAS NOT CHECKED"
    for name, (target, deps) in calling.items():
        assert deps == {target: "service_healthy"}, (
            f"{name} sends to {target} but waits on {deps}")
