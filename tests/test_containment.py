"""compose.yml and the Dockerfiles keep the containment README states.

The network rows (one internal network per adjacent pair, the edge alone on
a routed network and alone publishing a port, on loopback) and the
per-container rows (read-only root, user, capabilities, no-new-privileges,
memory equal to swap, pids, noexec tmpfs) are read from compose.yml; the
figures they are compared with are read from README's containment table. The
base-image and user rows are read from every Dockerfile.

compose.yml is read by a parser for the block-style subset the file uses. It
refuses flow collections, anchors, aliases, merge keys and block scalars, so a
construct it cannot read fails the test instead of passing it.
"""
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
README = (REPO / "README.md").read_text(encoding="utf-8")


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(text: str):
    text = text.strip()
    if text[:1] in ("{", "[", "&", "*", "|", ">") or text.startswith("<<"):
        raise ValueError(f"compose.yml construct this parser does not read: {text!r}")
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return {"true": True, "false": False}.get(text, text)


def _parse(text: str):
    """Block mappings and block sequences of scalars, by indentation."""
    lines = []
    if not all(ch == "\n" or " " <= ch <= "~" for ch in text):
        raise ValueError("a character outside printable ASCII, which YAML and this parser may read differently")
    for raw in text.splitlines():
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError("tab indentation")
        line = _strip_comment(raw)
        if line.strip():
            lines.append((len(line) - len(line.lstrip()), line.strip()))

    def block(i: int, indent: int):
        if lines[i][1].startswith("- "):
            seq = []
            while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                item = lines[i][1][2:]
                if re.match(r"^[\w.-]+:(\s|$)", item):
                    raise ValueError(f"a mapping inside a sequence is not read: {item!r}")
                seq.append(_scalar(item))
                i += 1
            return seq, i
        mapping = {}
        while i < len(lines) and lines[i][0] == indent:
            m = re.match(r"^([\w.-]+):(?:\s+(.*))?$", lines[i][1])
            if not m:
                raise ValueError(f"line not read: {lines[i][1]!r}")
            key, rest = m.group(1), m.group(2)
            if key in mapping:
                raise ValueError(f"duplicate key {key!r}")
            i += 1
            if rest:
                mapping[key] = _scalar(rest)
            elif i < len(lines) and lines[i][0] > indent:
                mapping[key], i = block(i, lines[i][0])
            elif i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                mapping[key], i = block(i, indent)
            else:
                mapping[key] = None
        if i < len(lines) and lines[i][0] > indent:
            raise ValueError(f"unexpected indentation at {lines[i][1]!r}")
        return mapping, i

    doc, end = block(0, lines[0][0])
    if end != len(lines):
        raise ValueError(f"stopped before the end at {lines[end][1]!r}")
    return doc


COMPOSE = _parse((REPO / "compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
NETWORKS = COMPOSE["networks"]

#: Every key compose.yml may use. A key outside these is refused rather than
#: left unread: `include`, `extends`, `profiles`, `network_mode`, a network
#: driver and the like change what runs without touching the rows read here.
TOP_KEYS = {"services", "networks", "volumes"}
SERVICE_KEYS = {"build", "image", "container_name", "depends_on", "environment", "init", "ipc",
                "read_only", "tmpfs", "user", "cap_drop", "security_opt", "mem_limit",
                "memswap_limit", "cpus", "pids_limit", "volumes", "networks", "restart", "ports"}
#: The writable mounts README names: the edge's read-only nginx.conf and the
#: decision log's named volume, which only permissions mounts.
MOUNTS = {"edge": ["./services/edge/nginx.conf:/etc/nginx/nginx.conf:ro"],
          "permissions": ["atl_decisions:/var/lib/atl"]}


def _chain() -> list[str]:
    """The request path: the edge, then its nginx upstream, then each NEXT_HOP_URL."""
    nginx = re.sub(r"#[^\n]*", "", (REPO / "services/edge/nginx.conf").read_text(encoding="utf-8"))
    (block,) = re.findall(r"upstream chain \{([^}]*)\}", nginx)
    (first,) = re.findall(r"\bserver\s+([a-z-]+):\d+", block)
    chain = ["edge", first]
    while True:
        url = (SERVICES[chain[-1]].get("environment") or {}).get("NEXT_HOP_URL")
        if not url:
            return chain
        host = re.match(r"^http://([a-z-]+):\d+/", url).group(1)
        assert host not in chain, f"the path loops at {host}"
        chain.append(host)


CHAIN = _chain()


def test_the_parser_refuses_what_it_cannot_read() -> None:
    for text, said in (("a: {b: 1}\n", "construct this parser does not read"),
                       ("a: &x 1\n", "construct this parser does not read"),
                       ("a: |\n  x\n", "construct this parser does not read"),
                       ("a:\n  - b: 1\n", "a mapping inside a sequence"),
                       ("a: 1\na: 2\n", "duplicate key")):
        with pytest.raises(ValueError, match=said):
            _parse(text)
    assert _parse("a:\n  b: \"1:2\"  # c\n  d:\n    - x\n") == {"a": {"b": "1:2", "d": ["x"]}}


def test_compose_uses_only_the_keys_this_test_reads() -> None:
    assert set(COMPOSE) <= TOP_KEYS, sorted(set(COMPOSE) - TOP_KEYS)
    for service, spec in SERVICES.items():
        assert set(spec) <= SERVICE_KEYS, (service, sorted(set(spec) - SERVICE_KEYS))
        assert isinstance(spec["networks"], list), f"{service} gives its networks options this test does not read"
    assert NETWORKS["lab_edge"] == {"driver": "bridge"}
    for net, spec in NETWORKS.items():
        if net != "lab_edge":
            assert spec == {"internal": True}, (net, spec)
    assert COMPOSE.get("volumes") == {"atl_decisions": None}
    others = [p.name for p in REPO.iterdir() if re.fullmatch(
        r"(docker-)?compose(\.override)?\.ya?ml", p.name) and p.name != "compose.yml"]
    assert others == [], f"compose would also read {others}"
    assert not (REPO / ".env").exists(), "compose reads .env, where COMPOSE_FILE can add a file of any name"


def test_the_only_mounts_are_the_two_readme_names() -> None:
    assert re.search(r"The\s+only\s+places\s+a\s+service's\s+user\s+can\s+write\s+are\s+one\s+`tmpfs`\s+per\s+"
                     r"container\s+at\s+`/tmp`,\s+mounted\s+`noexec,nosuid`,\s+and\s+a\s+named\s+volume\s+that\s+only\s+"
                     r"the\s+permissions\s+hop\s+mounts", README)
    assert re.search(r"`ipc:\s+none`\s+leaves\s+out\s+Docker's\s+`/dev/shm`,\s+and\s+`/dev/mqueue`\s+is\s+covered\s+by\s+"
                     r"a\s+read-only\s+`tmpfs`", README)
    for service, spec in SERVICES.items():
        assert (spec.get("volumes") or []) == MOUNTS.get(service, []), service
        tmpfs = spec.get("tmpfs") or []
        assert len(tmpfs) == 2 and tmpfs[0].startswith("/tmp:rw,"), (service, tmpfs)
        assert tmpfs[1] == "/dev/mqueue:ro,noexec,nosuid,size=4k", (service, tmpfs)


def test_the_path_runs_through_every_service_once() -> None:
    assert CHAIN == ["edge", "permissions", "tool-integrity", "layers", "egress", "front-door"]
    assert sorted(CHAIN) == sorted(SERVICES)


def test_each_adjacent_pair_shares_one_internal_network_nothing_else_joins() -> None:
    members: dict[str, list[str]] = {name: [] for name in NETWORKS}
    for service, spec in SERVICES.items():
        for net in spec.get("networks") or []:
            assert net in NETWORKS, f"{service} joins an undeclared network {net}"
            members[net].append(service)
    pairs = {frozenset(pair) for pair in zip(CHAIN, CHAIN[1:])}
    routed = [net for net, spec in NETWORKS.items() if not (spec or {}).get("internal") is True]
    assert routed == ["lab_edge"], f"networks with a route off the host: {routed}"
    assert members["lab_edge"] == ["edge"]
    internal = {net: frozenset(who) for net, who in members.items() if net != "lab_edge"}
    for net, who in internal.items():
        assert len(who) == 2 and who in pairs, f"{net} joins {sorted(who)}, not one adjacent pair"
    assert sorted(map(sorted, internal.values())) == sorted(map(sorted, pairs))


def test_only_the_edge_publishes_a_port_and_only_on_loopback() -> None:
    for service, spec in SERVICES.items():
        for key in ("network_mode", "extra_hosts", "pid", "privileged", "devices", "expose"):
            assert key not in spec, f"{service} sets {key}"
        if service != "edge":
            assert "ports" not in spec, f"{service} publishes a port"
    ports = SERVICES["edge"]["ports"]
    assert ports and all(p.startswith("127.0.0.1:") for p in ports), ports


def _row(control: str) -> str:
    (cell,) = re.findall(rf"^\| {re.escape(control)} \| ([^|]+) \|", README, re.M)
    return cell


def _per_role(cell: str, unit: str) -> dict[str, str]:
    m = re.match(rf"^(\d+{unit}) front door, (\d+{unit}) per gate, (\d+{unit}) edge\b", cell)
    assert m, cell
    return {"front-door": m.group(1), "gate": m.group(2), "edge": m.group(3)}


def _role(service: str) -> str:
    return service if service in ("front-door", "edge") else "gate"


@pytest.mark.parametrize("service", sorted(SERVICES))
def test_each_container_keeps_the_hardening_readme_states(service) -> None:
    spec = SERVICES[service]
    memory = _per_role(_row("Memory"), "m")
    pids = _per_role(_row("Processes").replace("`pids_limit`, ", ""), "")
    users = re.match(r"^`(\d+:\d+)` on the five inner services, `(\d+:\d+)` on the edge", _row("User"))
    assert spec.get("read_only") is True
    # No shared-memory mount, and no IPC namespace shared with another container or the host.
    assert spec.get("ipc") == "none", spec.get("ipc")
    assert spec.get("cap_drop") == ["ALL"] and "cap_add" not in spec
    assert spec.get("security_opt") == ["no-new-privileges:true"]
    assert spec.get("user") == (users.group(2) if service == "edge" else users.group(1))
    assert spec.get("mem_limit") == memory[_role(service)]
    assert spec.get("memswap_limit") == spec.get("mem_limit"), "swap above memory"
    assert str(spec.get("pids_limit")) == pids[_role(service)]
    tmpfs = spec.get("tmpfs") or []
    assert tmpfs, f"{service} has no tmpfs"
    for mount in tmpfs:
        options = mount.split(":", 1)[1].split(",")
        assert {"noexec", "nosuid"} <= set(options), mount
        # Mount options apply in order, so a later one would undo the two above.
        assert not {"exec", "suid", "dev"} & set(options), mount


DOCKERFILES = sorted((REPO / "services").glob("*/Dockerfile"))


def test_every_base_image_is_pinned_by_digest_and_counted_as_readme_says() -> None:
    m = re.search(r"every `FROM` pinned by digest, all (\d+) of them across the (\w+) Dockerfiles", README)
    words = {"six": 6}
    assert m and words[m.group(2)] == len(DOCKERFILES) == len(SERVICES)
    froms = []
    for path in DOCKERFILES:
        stages: set[str] = set()
        for line in path.read_text(encoding="utf-8").splitlines():
            fm = re.match(r"^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", line, re.I)
            if re.match(r"^\s*FROM\b", line, re.I):
                assert fm, f"{path}: FROM line not read: {line!r}"
                image = fm.group(1)
                assert image in stages or re.search(r"@sha256:[0-9a-f]{64}$", image), \
                    f"{path}: {image} has no digest"
                froms.append(image)
                if fm.group(2):
                    stages.add(fm.group(2))
            for source in re.findall(r"--(?:mount=[^\s]*?\bfrom|from)=([^\s,]+)", line):
                assert source in stages or re.search(r"@sha256:[0-9a-f]{64}$", source), \
                    f"{path}: {source} is pulled by tag in {line.strip()!r}"
    assert len(froms) == int(m.group(1))


@pytest.mark.parametrize("path", DOCKERFILES, ids=lambda p: p.parent.name)
def test_every_final_stage_runs_as_the_user_compose_names(path) -> None:
    text = path.read_text(encoding="utf-8")
    final = re.split(r"^\s*FROM\b.*$", text, flags=re.M | re.I)[-1]
    users = re.findall(r"^\s*USER\s+(\S+)\s*$", final, re.M | re.I)
    assert users, f"{path}: the final stage sets no USER"
    assert users[-1] == SERVICES[path.parent.name]["user"]


#: The environment each Dockerfile may set. Anything a gate reads from the
#: environment beyond these (MAX_PROMPT_CHARS, the hop timeouts) would change
#: a published figure with no file this suite reads changing.
DOCKERFILE_ENV = {
    "edge": set(),
    "front-door": {"NODE_ENV", "AGENT_PROVIDER", "HOST", "PORT"},
    "permissions": {"HOST", "PORT", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "ATL_DECISION_LOG"},
    "tool-integrity": {"HOST", "PORT", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"},
    "layers": {"HOST", "PORT", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"},
    "egress": {"HOST", "PORT", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"},
}


def _instructions(path: Path) -> list[tuple[str, str]]:
    """(keyword, arguments) of each instruction, continuations joined."""
    text = re.sub(r"\\\n", " ", path.read_text(encoding="utf-8"))
    out = []
    for line in text.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            word, _, rest = line.strip().partition(" ")
            out.append((word.upper(), rest))
    return out


@pytest.mark.parametrize("path", DOCKERFILES, ids=lambda p: p.parent.name)
def test_no_dockerfile_declares_a_volume_or_sets_an_unlisted_environment(path) -> None:
    service = path.parent.name
    instructions = _instructions(path)
    assert not [r for k, r in instructions if k == "VOLUME"], f"{path}: a VOLUME is a mount compose.yml does not show"
    names = set()
    for keyword, rest in instructions:
        if keyword == "ENV":
            names |= set(re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=", rest))
            assert "=" in rest, f"{path}: ENV in the legacy `ENV name value` form is not read"
        if keyword == "ARG":
            assert not re.match(r"MAX_PROMPT_CHARS\b", rest), f"{path}: {rest}"
    assert names <= DOCKERFILE_ENV[service], (service, sorted(names - DOCKERFILE_ENV[service]))


def test_the_edge_serves_a_docroot_its_own_user_cannot_write() -> None:
    text = (REPO / "services/edge/Dockerfile").read_text(encoding="utf-8")
    copies = re.findall(r"^\s*COPY\b.*\bsite/.*$", text, re.M)
    assert copies == ["COPY --chown=0:0 site/ /usr/share/nginx/html/"]
    into_docroot = re.findall(r"^\s*(?:COPY|ADD)\b.*\s/usr/share/nginx/html\S*\s*$", text, re.M)
    assert len(into_docroot) == 2
    for line in into_docroot:
        assert "--chown=0:0" in line and "--chmod" not in line, line
    joined = re.sub(r"\\\n", " ", text)
    assert not re.search(r"^\s*RUN\b.*/usr/share/nginx/html", joined, re.M)
    assert SERVICES["edge"]["user"] != "0:0"


def _uncommented(nginx: str) -> str:
    """nginx.conf without its comments: a `#` starts one only where a token may
    start, at the line's start or after a blank, `;`, `{` or `}`."""
    return "\n".join(re.sub(r"(?:^|(?<=[\s;{}]))#.*", "", line) for line in nginx.split("\n"))


def _locations(code: str) -> dict[str, str]:
    """Each `location <match> { ... }` body, found by counting braces."""
    out = {}
    for m in re.finditer(r"\blocation\s+([^{;]+?)\s*\{", code):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            i += 1
        assert m.group(1) not in out, f"location {m.group(1)} is declared twice"
        out[m.group(1)] = code[m.end():i - 1]
    return out


def test_the_edge_proxies_only_to_the_chain_upstream() -> None:
    nginx = (REPO / "services/edge/nginx.conf").read_text(encoding="utf-8")
    code = _uncommented(nginx)
    targets = re.findall(r"\b(?:proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass|scgi_pass)\s+([^;]+?)\s*;", code)
    assert targets and set(targets) == {"http://chain"}, targets


def test_only_the_two_rate_limited_routes_reach_the_chain() -> None:
    """README: POST /v1/act is the one route that runs the chain, and /healthz
    the one that asks it for health; each is rate-limited and method-limited."""
    code = _uncommented((REPO / "services/edge/nginx.conf").read_text(encoding="utf-8"))
    locations = _locations(code)
    proxied = {name: body for name, body in locations.items()
               if re.search(r"\b(?:proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass|scgi_pass)\b", body)}
    assert set(proxied) == {"= /v1/act", "= /healthz"}, sorted(proxied)
    for name, body in proxied.items():
        assert re.search(r"\blimit_req\s+zone=\w+", body), f"location {name} reaches the chain unlimited"
        assert re.search(r"\blimit_except\s+\w+", body), f"location {name} admits every method"
    assert len(re.findall(r"\bproxy_pass\b", code)) == len(proxied), "a proxy_pass outside a location"


@pytest.mark.parametrize("service", sorted(SERVICES))
def test_compose_builds_each_service_from_its_own_directory_and_nothing_else(service) -> None:
    """The recipe stamp hashes services/<svc>/Dockerfile and what it copies;
    a build arg, target or other context would build something else."""
    assert SERVICES[service]["build"] == {"context": f"./services/{service}"}


#: Each service's whole environment in compose.yml, which overrides the image's
#: own, with its CPU share and its /tmp mount. A change to one is made here as well.
ENVIRONMENT = {'front-door': {'AGENT_PROVIDER': 'mock',
                'HOST': '0.0.0.0',
                'PORT': '3000',
                'REQUEST_TIMEOUT_MS': '14000',
                'LOG_LEVEL': 'info'},
 'permissions': {'HOST': '0.0.0.0',
                 'PORT': '3000',
                 'NEXT_HOP_URL': 'http://tool-integrity:3000/v1/act',
                 'HOP_TIMEOUT_SECONDS': '60',
                 'ATL_DECISION_LOG': '/var/lib/atl/decisions.jsonl'},
 'tool-integrity': {'HOST': '0.0.0.0',
                    'PORT': '3000',
                    'NEXT_HOP_URL': 'http://layers:3000/v1/act',
                    'HOP_TIMEOUT_SECONDS': '50'},
 'egress': {'HOST': '0.0.0.0',
            'PORT': '3000',
            'NEXT_HOP_URL': 'http://front-door:3000/v1/chat',
            'HOP_TIMEOUT_SECONDS': '30',
            'SCREEN_SECONDS': '10'},
 'layers': {'HOST': '0.0.0.0',
            'PORT': '3000',
            'NEXT_HOP_URL': 'http://egress:3000/v1/act',
            'HOP_TIMEOUT_SECONDS': '40'},
 'edge': {}}
CPUS = {'front-door': '1.0',
 'permissions': '0.5',
 'tool-integrity': '0.5',
 'egress': '0.5',
 'layers': '0.5',
 'edge': '0.5'}
TMP_MOUNT = {'front-door': '/tmp:rw,noexec,nosuid,size=64m',
 'permissions': '/tmp:rw,noexec,nosuid,size=32m',
 'tool-integrity': '/tmp:rw,noexec,nosuid,size=32m',
 'egress': '/tmp:rw,noexec,nosuid,size=32m',
 'layers': '/tmp:rw,noexec,nosuid,size=32m',
 'edge': '/tmp:rw,noexec,nosuid,size=32m'}


def test_each_service_runs_with_exactly_the_environment_its_table_states() -> None:
    assert {name: spec.get("environment") or {} for name, spec in SERVICES.items()} == ENVIRONMENT


def test_the_decision_log_is_on_the_named_volume() -> None:
    """README keeps the log on the volume only permissions mounts, so a
    rebuild or a restart continues one chain."""
    (volume,) = MOUNTS["permissions"]
    log = SERVICES["permissions"]["environment"]["ATL_DECISION_LOG"]
    assert log.startswith(volume.split(":", 1)[1] + "/"), log


def test_each_container_has_a_cpu_share_and_a_sized_tmp() -> None:
    assert {name: spec.get("cpus") for name, spec in SERVICES.items()} == CPUS
    assert {name: spec["tmpfs"][0] for name, spec in SERVICES.items()} == TMP_MOUNT
    assert all(re.search(r",size=\d+m$", mount) for mount in TMP_MOUNT.values()), TMP_MOUNT
    # A gate that stops comes back, so the path is whole again without a hand on it.
    assert {spec.get("restart") for spec in SERVICES.values()} == {"unless-stopped"}


def test_each_container_and_image_has_the_name_the_documents_use() -> None:
    sample = (REPO / "SAMPLE_RUN.md").read_text(encoding="utf-8")
    for service, spec in SERVICES.items():
        assert spec["container_name"] == "atl-" + service and "atl-" + service in sample, service
        assert re.fullmatch(r"ai-trust-lab/%s:\d+\.\d+\.\d+" % service, spec["image"]), spec["image"]
    images = {spec["image"] for spec in SERVICES.values()}
    named = set(re.findall(r"ai-trust-lab/[a-z-]+:[\d.]+\d", README + sample))
    assert "ai-trust-lab/layers:0.3.0" in named and named <= images, named - images
