"""The edge's request limits: the figures README states, on the routes it names.

The run limit counts POST requests to /v1/act and nothing else.

nginx does not count a request whose zone key is empty, so the `runs` zone is
keyed on a variable that holds the client address for a POST and is empty for
every other method. A refused method then leaves the shared run budget alone.
"""
import re
from pathlib import Path

CONF = Path(__file__).resolve().parents[1] / "services" / "edge" / "nginx.conf"


def _conf():
    return re.sub(r"#[^\n]*", "", CONF.read_text(encoding="utf-8"))


def test_the_run_zone_is_keyed_only_for_post():
    conf = _conf()
    zone = re.search(r"limit_req_zone\s+(\$\w+)\s+zone=runs:", conf)
    assert zone, "nginx.conf defines no `runs` zone"
    key = zone.group(1)
    assert key != "$binary_remote_addr", (
        "the run zone counts every method, so a refused GET spends a run")
    mapping = re.search(r"map\s+\$request_method\s+" + re.escape(key)
                        + r"\s*\{([^}]*)\}", conf)
    assert mapping, f"{key} is not mapped from the request method"
    rows = dict(line.split(None, 1) for line in
                (r.strip().rstrip(";") for r in mapping.group(1).split("\n"))
                if line)
    assert rows.get("POST") == "$binary_remote_addr"
    assert rows.get("default") == '""'
    assert set(rows) == {"POST", "default"}


def test_the_run_route_uses_the_run_zone_and_admits_only_post():
    block = re.search(r"(?m)^\s*location\s*=\s*/v1/act\s*\{(.*?)\n    \}", _conf(),
                      re.S)
    assert block, "nginx.conf has no /v1/act location"
    body = block.group(1)
    assert re.search(r"limit_req\s+zone=runs\b", body)
    assert re.search(r"limit_except\s+POST\s*\{\s*deny\s+all;\s*\}", body)


def _location(path):
    block = re.search(r"(?m)^\s*location\s*=\s*" + re.escape(path)
                      + r"\s*\{(.*?)\n    \}", _conf(), re.S)
    assert block, f"nginx.conf has no {path} location"
    return block.group(1)


def _readme_rates():
    """(runs a minute, burst, health checks a minute) from README's Request rate row."""
    readme = (CONF.parents[2] / "README.md").read_text(encoding="utf-8")
    row = re.search(r"^\| Request rate \| (\d+) a minute keyed on address, burst (\d+),.*?; "
                    r"(\d+) a minute on `/healthz` \|", readme, re.M)
    assert row, "README's Request rate row is not in a form this test reads"
    return tuple(int(g) for g in row.groups())


def test_the_zones_carry_the_rates_readme_states():
    runs, _, health = _readme_rates()
    conf = _conf()
    assert re.search(rf"limit_req_zone\s+\$runs_key\s+zone=runs:\w+\s+rate={runs}r/m;", conf)
    assert re.search(rf"limit_req_zone\s+\$binary_remote_addr\s+zone=health:\w+\s+rate={health}r/m;", conf)


def test_the_run_route_allows_the_burst_readme_states_and_answers_429():
    _, burst, _ = _readme_rates()
    body = _location("/v1/act")
    assert re.search(rf"limit_req\s+zone=runs\s+burst={burst}\s+nodelay;", body)
    assert re.search(r"limit_req_status\s+429;", body)


def test_the_health_route_admits_only_get_and_head_and_asks_the_hop_with_get():
    body = _location("/healthz")
    assert re.search(r"limit_except\s+GET\s*\{\s*deny\s+all;\s*\}", body)
    assert re.search(r"proxy_method\s+GET;", body)
    assert re.search(r"limit_req\s+zone=health\b", body)
    assert re.search(r"limit_req_status\s+429;", body)


def test_no_limit_only_logs():
    """`limit_req_dry_run on` counts requests and refuses none, so the limits
    README states would print in the config and stop nothing."""
    assert not re.search(r"\blimit_req_dry_run\b", _conf())
