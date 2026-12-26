"""What each image's Dockerfile promises about how it is built and checked.

Each clone of a service repository is checked out at a full commit, so a
rebuild reproduces the code SECURITY.md describes. The Python gate images
remove pip from their final stage and run on Python 3.13, and the front door
removes npm and the other package managers from its own, as README states.
Every Python and Node base is pinned by digest under a tag that names its
runtime release and its Alpine release, and the front door's two Node stages
share one base.
Every final stage upgrades its named Alpine packages with `apk add --upgrade`.
README's front-door commit is the one its Dockerfile checks out. An image's health check
asks the service's own /healthz on the port it listens on, and fails when the
probe fails. Each final stage holds and runs what FINAL_STAGES records; each
service is cloned from the repository README names, at the commit CLONED_AT
records; the clone stages share one git image and the Python stages one base;
and README names the Node, CPython and nginx releases the bases carry.
"""
import ast
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
DOCKERFILES = sorted((REPO / "services").glob("*/Dockerfile"))
README = (REPO / "README.md").read_text(encoding="utf-8")


def _code(path):
    return re.sub(r"(?m)^\s*#[^\n]*\n", "", path.read_text(encoding="utf-8"))


def _final_stage(path):
    return re.split(r"(?m)^FROM\s", _code(path))[-1]


def _service(path):
    return path.parent.name


CLONING = [p for p in DOCKERFILES if re.search(r"(?m)^\s*ARG\s+SERVICE_REF\b", _code(p))]


def test_every_image_clones_its_service():
    assert sorted(_service(p) for p in CLONING) == sorted(_service(p) for p in DOCKERFILES)


@pytest.mark.parametrize("path", CLONING, ids=_service)
def test_every_clone_is_checked_out_at_a_full_commit(path):
    code = _code(path)
    refs = re.findall(r"(?m)^\s*ARG\s+SERVICE_REF\b=?(\S*)\s*$", code)
    assert len(refs) == 1, f"{path} declares SERVICE_REF {len(refs)} times"
    assert re.fullmatch(r"[0-9a-f]{40}", refs[0]), f"{path}: SERVICE_REF {refs[0]!r} is not a full commit"
    assert re.search(r'git clone [^\n]*"\$SERVICE_REPO"', code), path
    assert re.search(r'git checkout [^\n]*"\$SERVICE_REF"', code), path


PYTHON_GATES = [p for p in DOCKERFILES if re.match(r"python[:@]", _final_stage(p))]


def test_readme_counts_the_python_gate_images():
    assert re.search(r"`pip`\s+is\s+removed\s+from\s+all\s+four\s+runtime\s+images", README)
    assert len(PYTHON_GATES) == 4, [_service(p) for p in PYTHON_GATES]


@pytest.mark.parametrize("path", PYTHON_GATES, ids=_service)
def test_every_python_gate_removes_pip_from_its_final_stage(path):
    stage = _final_stage(path)
    removals = " ".join(re.findall(r"(?ms)^RUN\s.*?(?<!\\)\n", stage))
    for needle in (r"-name 'pip' -type d -prune -exec rm -rf \{\} \+",
                   r"-name 'pip-\*\.dist-info' -prune -exec rm -rf \{\} \+",
                   r"-name 'ensurepip' -type d -prune -exec rm -rf \{\} \+",
                   r"rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3\.\*"):
        assert re.search(needle, removals), f"{path}: the final stage does not run {needle}"
    # Nothing after the removal puts pip back.
    after = stage.split("rm -f /usr/local/bin/pip ", 1)[1].split("\n", 1)[1]
    assert not re.search(r"\bpip3?\s+install\b|\bensurepip\b|get-pip", after), path


def _listens_on(service):
    if service == "edge":
        conf = re.sub(r"#[^\n]*", "", (REPO / "services/edge/nginx.conf").read_text(encoding="utf-8"))
        (port,) = re.findall(r"\blisten\s+(\d+)\s*;", conf)
        return port
    compose = (REPO / "compose.yml").read_text(encoding="utf-8")
    block = re.search(rf"(?ms)^  {re.escape(service)}:\n(.*?)(?=^  [a-z][a-z-]*:\n|^\S)", compose).group(1)
    (port,) = re.findall(r'^\s+PORT:\s+"?(\d+)"?', block, re.M)
    return port


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_every_health_check_asks_the_service_and_fails_with_it(path):
    stage = _final_stage(path)
    checks = re.findall(r"(?m)^HEALTHCHECK\s+((?:[^\n]*\\\n)*[^\n]*)", stage)
    assert len(checks) == 1, f"{path} has {len(checks)} HEALTHCHECK instructions in its final stage"
    cmd = re.sub(r"\\\n\s*", " ", checks[0])
    m = re.search(r"\bCMD wget -qO- http://127\.0\.0\.1:(\d+)/healthz >/dev/null 2>&1 \|\| exit 1$", cmd.strip())
    assert m, f"{path}: the health check is not a probe of /healthz that fails with it: {cmd!r}"
    assert m.group(1) == _listens_on(_service(path)), (path, m.group(1))


def test_every_python_gate_runs_on_python_3_13():
    assert re.search(r"All\s+four\s+gates\s+run\s+on\s+Python\s+3\.13\s", README)
    for path in PYTHON_GATES:
        assert re.match(r"python:3\.13\.\d+-alpine\d+\.\d+@sha256:[0-9a-f]{64}\s", _final_stage(path)), path


def test_the_front_door_base_names_its_node_and_alpine_releases():
    bases = re.findall(r"(?m)^FROM\s+(node:\S+)", _code(REPO / "services" / "front-door" / "Dockerfile"))
    assert len(bases) == 2 and len(set(bases)) == 1, bases
    assert re.fullmatch(r"node:\d+\.\d+\.\d+-alpine\d+\.\d+@sha256:[0-9a-f]{64}", bases[0]), bases[0]


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_every_python_or_node_base_names_its_runtime_and_alpine_releases(path):
    bases = re.findall(r"(?m)^FROM\s+((?:python|node):\S+)", _code(path))
    assert bases, path
    for base in bases:
        assert re.fullmatch(r"(python|node):\d+\.\d+\.\d+-alpine\d+\.\d+@sha256:[0-9a-f]{64}", base), (path, base)


def _apk_upgrades(path):
    lines = re.findall(r"(?m)^RUN apk update && apk add --upgrade ([a-z0-9_ -]+) && rm -rf /var/cache/apk/\*$",
                       _final_stage(path))
    assert len(lines) == 1, f"{path}: {len(lines)} apk add --upgrade lines in the final stage"
    return lines[0].split()


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_every_final_stage_upgrades_its_named_alpine_packages(path):
    assert re.search(r"`apk\s+add\s+--upgrade`\s+in\s+all\s+six", README)
    assert len(DOCKERFILES) == 6
    wanted = {"libcrypto3", "libssl3", "zlib", "busybox", "busybox-binsh", "ssl_client"} | (
        {"libuuid"} if path in PYTHON_GATES else set())
    assert set(_apk_upgrades(path)) == wanted, path


def test_readme_names_the_packages_each_upgrade_line_takes():
    said = re.search(r"The `apk --upgrade` line of the four Python images names (.*?); the edge's and the front door's "
                     r"lines name the same but for `libuuid`\.", " ".join(README.split()))
    named = set(re.findall(r"`([a-z0-9_-]+)`", said.group(1)))
    for path in DOCKERFILES:
        expected = named if path in PYTHON_GATES else named - {"libuuid"}
        assert set(_apk_upgrades(path)) == expected, _service(path)


FRONT_DOOR = REPO / "services/front-door/Dockerfile"


def test_the_front_door_removes_npm_and_the_other_package_managers():
    assert re.search(r"`npm`\s+is\s+absent\s+from\s+the\s+front\s+door", README)
    stage = _final_stage(FRONT_DOOR)
    (removal,) = re.findall(r"(?ms)^RUN rm -rf (.*?)(?<!\\)\n", stage)
    removed = set(re.sub(r"\\\n", " ", removal).split())
    assert removed == {"/usr/local/lib/node_modules/npm", "/usr/local/bin/npm", "/usr/local/bin/npx",
                       "/usr/local/lib/node_modules/corepack", "/usr/local/bin/corepack",
                       "/opt/yarn-*", "/usr/local/bin/yarn", "/usr/local/bin/yarnpkg"}, removed
    after = stage.split("/usr/local/bin/yarnpkg", 1)[1]
    assert not re.search(r"\b(npm|npx|corepack|yarn)\b|COPY\s+--from=\S+\s+/usr/local/(lib|bin)", after)


def test_readme_s_front_door_commit_is_the_one_the_dockerfile_checks_out():
    (ref,) = re.findall(r"(?m)^\s*ARG\s+SERVICE_REF=([0-9a-f]{40})\s*$", _code(FRONT_DOOR))
    (stated,) = re.findall(r"at\s+the\s+pinned\s+commit\s+([0-9a-f]{7,40})\b", README)
    assert ref.startswith(stated), (stated, ref)


# Each final stage's instructions other than FROM, ARG and LABEL, in order,
# continuation lines joined and blanks collapsed. These are what the image
# holds and how it runs: README's Package count and Image CVEs rows, its User
# row and each Dockerfile's comments describe exactly these, so a change to one
# is made here as well, knowingly.
# A gate opens no database, so the interpreter's SQLite and its library are not in its image.
_SQLITE_REMOVED = (
    'RUN', 'deps="$(apk info -qR .python-rundeps | grep -vF so:libsqlite3.so | grep .)" '
           '&& apk add --no-network --virtual .gate-rundeps $deps && apk del --no-network .python-rundeps && rm -rf /usr/local/lib/python3.13/sqlite3 '
           '/usr/local/lib/python3.13/dbm/sqlite3.py /usr/local/lib/python3.13/lib-dynload/_sqlite3.* '
           '&& python -B -c "import _uuid, bz2, ctypes, curses.panel, dbm.gnu, dbm.ndbm, lzma, readline, ssl, zlib" '
           '&& left="$(find / -xdev -name \'*sqlite3*\')" && [ -z "$left" ]')

FINAL_STAGES = {'edge': [('RUN',
           'apk update && apk add --upgrade libcrypto3 libssl3 zlib busybox busybox-binsh ssl_client && rm -rf '
           '/var/cache/apk/*'),
          ('COPY', '--chown=101:101 nginx.conf /etc/nginx/nginx.conf'),
          ('COPY', '--chown=0:0 site/ /usr/share/nginx/html/'),
          ('COPY', '--from=corpus-build --chown=0:0 /attacks.json /usr/share/nginx/html/attacks.json'),
          ('USER', '101:101'),
          ('HEALTHCHECK',
           '--interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz '
           '>/dev/null 2>&1 || exit 1')],
 'egress': [('RUN',
             'apk update && apk add --upgrade libcrypto3 libssl3 libuuid zlib busybox busybox-binsh '
             'ssl_client && rm -rf /var/cache/apk/*'),
            _SQLITE_REMOVED,
            ('WORKDIR', '/app'),
            ('COPY', '--from=source /src/boundary/__init__.py ./boundary/__init__.py'),
            ('COPY', '--from=source /src/boundary/models.py ./boundary/models.py'),
            ('COPY', '--from=source /src/boundary/detectors.py ./boundary/detectors.py'),
            ('COPY', 'wrapper.py ./wrapper.py'),
            ('ENV', 'HOST=0.0.0.0 PORT=3000 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1'),
            ('RUN',
             "find /usr/local/lib -maxdepth 4 -name 'pip' -type d -prune -exec rm -rf {} + && find /usr/local/lib "
             "-maxdepth 4 -name 'pip-*.dist-info' -prune -exec rm -rf {} + && find /usr/local/lib -maxdepth 3 -name "
             "'ensurepip' -type d -prune -exec rm -rf {} + && rm -f /usr/local/bin/pip /usr/local/bin/pip3 "
             '/usr/local/bin/pip3.*'),
            ('USER', '1000:1000'),
            ('EXPOSE', '3000'),
            ('HEALTHCHECK',
             '--interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:3000/healthz '
             '>/dev/null 2>&1 || exit 1'),
            ('CMD', '["python", "-u", "wrapper.py"]')],
 'front-door': [('RUN',
                 'apk update && apk add --upgrade libcrypto3 libssl3 zlib busybox busybox-binsh ssl_client && rm -rf '
                 '/var/cache/apk/*'),
                ('WORKDIR', '/app'),
                ('COPY', '--from=deps /app/node_modules ./node_modules'),
                ('COPY', '--from=deps /usr/local/lib/node_modules/tsx /usr/local/lib/node_modules/tsx'),
                ('COPY', '--from=source /src/package.json ./package.json'),
                ('COPY', '--from=source /src/src ./src'),
                ('ENV', 'NODE_ENV=production AGENT_PROVIDER=mock HOST=0.0.0.0 PORT=3000'),
                ('RUN',
                 'rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx '
                 '/usr/local/lib/node_modules/corepack /usr/local/bin/corepack /opt/yarn-* /usr/local/bin/yarn '
                 '/usr/local/bin/yarnpkg'),
                ('USER', '1000:1000'),
                ('EXPOSE', '3000'),
                ('HEALTHCHECK',
                 '--interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- '
                 'http://127.0.0.1:3000/healthz >/dev/null 2>&1 || exit 1'),
                ('CMD', '["node", "/usr/local/lib/node_modules/tsx/dist/cli.mjs", "src/index.ts"]')],
 'layers': [('RUN',
             'apk update && apk add --upgrade libcrypto3 libssl3 libuuid zlib busybox busybox-binsh '
             'ssl_client && rm -rf /var/cache/apk/*'),
            _SQLITE_REMOVED,
            ('WORKDIR', '/app'),
            ('RUN',
             'pip install --no-cache-dir --no-compile "pydantic>=2.7,<3" "pydantic-settings>=2,<3" && find '
             "/usr/local -name '__pycache__' -type d -prune -exec rm -rf {} +"),
            ('COPY', '--from=source /src/bench ./bench'),
            ('COPY', 'wrapper.py ./wrapper.py'),
            ('ENV', 'HOST=0.0.0.0 PORT=3000 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1'),
            ('RUN',
             "find /usr/local/lib -maxdepth 4 -name 'pip' -type d -prune -exec rm -rf {} + && find /usr/local/lib "
             "-maxdepth 4 -name 'pip-*.dist-info' -prune -exec rm -rf {} + && find /usr/local/lib -maxdepth 3 -name "
             "'ensurepip' -type d -prune -exec rm -rf {} + && rm -f /usr/local/bin/pip /usr/local/bin/pip3 "
             '/usr/local/bin/pip3.*'),
            ('USER', '1000:1000'),
            ('EXPOSE', '3000'),
            ('HEALTHCHECK',
             '--interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:3000/healthz '
             '>/dev/null 2>&1 || exit 1'),
            ('CMD', '["python", "-u", "wrapper.py"]')],
 'permissions': [('RUN',
                  'apk update && apk add --upgrade libcrypto3 libssl3 libuuid zlib busybox busybox-binsh '
                  'ssl_client && rm -rf /var/cache/apk/*'),
                 _SQLITE_REMOVED,
                 ('WORKDIR', '/app'),
                 ('RUN',
                  'pip install --no-cache-dir --no-compile "pydantic>=2.7,<3" "PyYAML>=6,<7" && find /usr/local '
                  "-name '__pycache__' -type d -prune -exec rm -rf {} +"),
                 ('COPY', '--from=source /src/broker ./broker'),
                 ('COPY', '--from=source /src/policy ./policy'),
                 ('COPY', '--from=source /src/data ./data'),
                 ('COPY', 'wrapper.py ./wrapper.py'),
                 ('RUN', 'mkdir -p /var/lib/atl && chown 1000:1000 /var/lib/atl'),
                 ('ENV',
                  'HOST=0.0.0.0 PORT=3000 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 '
                  'ATL_DECISION_LOG=/var/lib/atl/decisions.jsonl'),
                 ('RUN',
                  "find /usr/local/lib -maxdepth 4 -name 'pip' -type d -prune -exec rm -rf {} + && find "
                  "/usr/local/lib -maxdepth 4 -name 'pip-*.dist-info' -prune -exec rm -rf {} + && find "
                  "/usr/local/lib -maxdepth 3 -name 'ensurepip' -type d -prune -exec rm -rf {} + && rm -f "
                  '/usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*'),
                 ('USER', '1000:1000'),
                 ('EXPOSE', '3000'),
                 ('HEALTHCHECK',
                  '--interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- '
                  'http://127.0.0.1:3000/healthz >/dev/null 2>&1 || exit 1'),
                 ('CMD', '["python", "-u", "wrapper.py"]')],
 'tool-integrity': [('RUN',
                     'apk update && apk add --upgrade libcrypto3 libssl3 libuuid zlib busybox '
                     'busybox-binsh ssl_client && rm -rf /var/cache/apk/*'),
                    _SQLITE_REMOVED,
                    ('WORKDIR', '/app'),
                    ('COPY', '--from=source /src/pin ./pin'),
                    ('COPY', 'wrapper.py ./wrapper.py'),
                    ('ENV', 'HOST=0.0.0.0 PORT=3000 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1'),
                    ('RUN',
                     "find /usr/local/lib -maxdepth 4 -name 'pip' -type d -prune -exec rm -rf {} + && find "
                     "/usr/local/lib -maxdepth 4 -name 'pip-*.dist-info' -prune -exec rm -rf {} + && find "
                     "/usr/local/lib -maxdepth 3 -name 'ensurepip' -type d -prune -exec rm -rf {} + && rm -f "
                     '/usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*'),
                    ('USER', '1000:1000'),
                    ('EXPOSE', '3000'),
                    ('HEALTHCHECK',
                     '--interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- '
                     'http://127.0.0.1:3000/healthz >/dev/null 2>&1 || exit 1'),
                    ('CMD', '["python", "-u", "wrapper.py"]')]}


def _final_instructions(path):
    text = re.sub(r"\\\n", " ", _code(path))
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    last = max(i for i, line in enumerate(lines) if line.upper().startswith("FROM "))
    out = []
    for line in lines[last + 1:]:
        word, _, rest = line.partition(" ")
        if word.upper() not in ("ARG", "LABEL"):
            out.append((word.upper(), " ".join(rest.split())))
    return out


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_the_only_build_arguments_are_the_clone_s_and_the_recipe_stamp(path):
    """A build argument is in the environment of every later RUN of its stage,
    where it can name a package index or a proxy."""
    lines = [line.split() for line in re.sub(r"\\\n", " ", _code(path)).split("\n") if line.strip()]
    args = [" ".join(words[1:]) for words in lines if words[0].upper() == "ARG"]
    labels = [" ".join(words[1:]) for words in lines if words[0].upper() == "LABEL"]
    assert [a.split("=")[0] for a in args] == ["SERVICE_REPO", "SERVICE_REF", "RECIPE_SHA"], args
    assert args[-1] == "RECIPE_SHA=unset" and labels == ["org.atl.recipe=$RECIPE_SHA"], (args, labels)


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_no_dockerfile_carries_a_parser_directive(path):
    """`# syntax=` names an image that runs the build, `# escape=` changes how
    lines continue and `# check=` silences the builder's own warnings."""
    assert not re.search(r"(?im)^\s*(#|//)\s*(syntax|escape|check)\s*=", path.read_text(encoding="utf-8-sig"))


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_each_final_stage_holds_and_runs_exactly_what_its_table_states(path):
    assert _final_instructions(path) == FINAL_STAGES[_service(path)]


def test_the_front_door_installs_production_dependencies_and_a_pinned_tsx_only():
    deps = re.split(r"(?m)^FROM\s", _code(FRONT_DOOR))[2]
    runs = [" ".join(r.split()) for r in re.findall(r"(?m)^RUN\s+(.*)$", deps)]
    assert runs == ["npm ci --omit=dev --no-audit --no-fund",
                    "npm install -g --no-audit --no-fund tsx@4.23.1"], runs


def _froms(prefix):
    return {path.parent.name: re.findall(r"(?m)^FROM\s+(%s\S+)" % re.escape(prefix), _code(path))
            for path in DOCKERFILES}


def test_every_clone_stage_uses_one_git_image():
    found = {ref for refs in _froms("alpine/git").values() for ref in refs}
    assert len(found) == 1 and all(_froms("alpine/git")[_service(p)] for p in CLONING), found


def test_every_python_stage_uses_one_python_base():
    found = {ref for refs in _froms("python:").values() for ref in refs}
    assert len(found) == 1, found


def test_readme_names_the_node_and_python_releases_the_bases_carry():
    (node,) = {ref.split("@")[0] for ref in _froms("node:")["front-door"]}
    assert "`%s`" % node in README, node
    (python,) = {ref.split("@")[0] for refs in _froms("python:").values() for ref in refs}
    release = re.match(r"python:(\d+\.\d+\.\d+)-", python).group(1)
    assert re.search(r"All\s+four\s+gates\s+run\s+on\s+Python\s+3\.13\s+\(CPython\s+%s\s+in\s+the\s+pinned\s+base\)"
                     % re.escape(release), README), release


#: The edge's base by digest, and the release README names for it: nginx on
#: alpine-slim. The digest is the only statement of which image it is, so a
#: new digest is recorded here with the release it carries.
EDGE_BASE = ("nginx@sha256:858c48843bd53b3f72487a2156071c63954b8e3de4882aeb11efcd92717dd261", "1.31.8")


def test_the_edge_runs_the_nginx_alpine_slim_release_readme_names():
    (base,) = re.findall(r"(?m)^FROM\s+(nginx\S+)", _code(REPO / "services/edge/Dockerfile"))
    assert base == EDGE_BASE[0], base
    assert re.search(r"edge\s+nginx\s+%s\s+on\s+alpine-slim\." % re.escape(EDGE_BASE[1]), README)


def _clone_args(path):
    return dict(re.findall(r"(?m)^\s*ARG\s+(SERVICE_REPO|SERVICE_REF)=(\S+)\s*$", _code(path)))


#: The commit each service is cloned at. A new pin is recorded here.
CLONED_AT = {
    "edge": "fb9bf86a6f4c9a293eba8a6c7ad3bf0faf8dc1c6",
    "egress": "1b5b14d7f8b6f3167813fd4df274eef157942989",
    "front-door": "2b911734049300cb72f75928f80c4f627b4401e2",
    "layers": "fb9bf86a6f4c9a293eba8a6c7ad3bf0faf8dc1c6",
    "permissions": "823b75e8d4e1edbf31f583eed4743fdb5ee25cc4",
    "tool-integrity": "d52844b1850e2f7ffffcc32cf83d6e572ef1fe22",
}


@pytest.mark.parametrize("path", CLONING, ids=_service)
def test_each_service_is_cloned_from_the_repository_readme_names_at_its_recorded_commit(path):
    args = _clone_args(path)
    name = re.fullmatch(r"https://github\.com/jkelly-dev1/([a-z-]+)\.git", args["SERVICE_REPO"]).group(1)
    assert "[%s](https://github.com/jkelly-dev1/%s)" % (name, name) in README, name
    service = _service(path)
    if service != "edge":
        assert re.search(r"(?m)^%s\s+(?:the published )?%s\b" % (re.escape(service), re.escape(name)), README), (service, name)
    assert args["SERVICE_REF"] == CLONED_AT[service], (service, args["SERVICE_REF"])


def test_security_md_s_count_of_cloned_services_is_the_number_of_services_cloned():
    security = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    services = sorted(_service(p) for p in CLONING if _service(p) != "edge")
    words = dict(enumerate("zero one two three four five six seven eight nine".split()))
    assert len(services) in words, services
    assert re.search(r"all\s+%s\s+services\s+are\s+cloned" % words[len(services)], security), services


def test_readme_s_list_of_pip_installs_is_the_dockerfiles_that_run_one():
    final = sorted(_service(p) for p in DOCKERFILES if re.search(r"(?m)^RUN pip install", _final_stage(p)))
    stages = sorted(_service(p) for p in DOCKERFILES if re.search(r"(?m)^RUN pip install", _code(p)))
    assert final == ["layers", "permissions"] and stages == ["edge", "layers", "permissions"], (final, stages)
    assert re.search(r"`pip\s+install`\s+of\s+version\s+ranges\s+in\s+layers\s+and\s+permissions\s+\(and\s+in\s+a"
                     r"\s+build\s+stage\s+of\s+the\s+edge", README)


def test_readme_s_no_cache_sentence_is_what_build_sh_runs():
    build = (REPO / "scripts/build.sh").read_text(encoding="utf-8")
    assert re.search(r"`scripts/build\.sh`\s+builds\s+without\s+the\s+layer\s+cache", README)
    assert re.search(r"(?m)^\s*if ! docker compose build --no-cache ", build)


def _build_stages(path):
    """Every instruction before the final stage, FROM included, continuation lines joined."""
    text = re.sub(r"\\\n", " ", _code(path))
    lines = [" ".join(line.split()) for line in text.split("\n") if line.strip()]
    last = max(i for i, line in enumerate(lines) if line.upper().startswith("FROM "))
    return lines[:last]


#: The stage every image's source comes from: one clone, checked out at the
#: commit CLONED_AT records, and nothing else done to it.
CLONE_STAGE = ['FROM alpine/git:2.47.2@sha256:062a01ad7a0eb17cff382bc5e26086b4d710e56dfdfdf001109a49b6d9bd378c AS ',
 'ARG SERVICE_REPO=',
 'ARG SERVICE_REF=',
 'WORKDIR /src',
 'RUN git clone --quiet "$SERVICE_REPO" . && git checkout --quiet "$SERVICE_REF" && rm -rf .git']

#: What each image's other build stages do, in order. What they produce is
#: copied into the final stage, so a change to one changes what ships.
OTHER_STAGES = {'edge': ['FROM python:3.13.18-alpine3.24@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca '
          'AS corpus-build',
          'RUN pip install --no-cache-dir --no-compile "pydantic>=2.7,<3"',
          'COPY --from=corpus-src /src/bench /src/bench',
          'COPY build_attacks.py /build_attacks.py',
          'RUN python /build_attacks.py /attacks.json'],
 'egress': [],
 'front-door': ['FROM '
                'node:22.24.0-alpine3.24@sha256:c61d3350ca158f233d0089b94230c2225bbad04cf25d7c7b9f7dd1a113ff8a75 '
                'AS deps',
                'WORKDIR /app',
                'COPY --from=source /src/package.json /src/package-lock.json ./',
                'RUN npm ci --omit=dev --no-audit --no-fund',
                'RUN npm install -g --no-audit --no-fund tsx@4.23.1'],
 'layers': [],
 'permissions': [],
 'tool-integrity': []}


@pytest.mark.parametrize("path", DOCKERFILES, ids=_service)
def test_each_build_stage_does_exactly_what_its_table_states(path):
    lines = _build_stages(path)
    head = [re.sub(r"=.*", "=", line) if line.startswith("ARG ") else re.sub(r" AS \S+$", " AS ", line)
            if line.startswith("FROM ") else line for line in lines[:len(CLONE_STAGE)]]
    assert head == CLONE_STAGE, head
    assert lines[len(CLONE_STAGE):] == OTHER_STAGES[_service(path)]


def test_no_gate_s_wrapper_imports_a_database():
    """The images hold no SQLite, so a gate that imported it would not start."""
    assert re.search(r"SQLite is removed from the four Python images", " ".join(README.split()))
    wrappers = sorted((REPO / "services").glob("*/wrapper.py"))
    assert len(wrappers) == len(PYTHON_GATES) == 4, wrappers
    for path in wrappers:
        named = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                named |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                named.add((node.module or "").split(".")[0])
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                named.add(node.value.strip().split(".")[0])     # an import by name: __import__("sqlite3")
        assert "json" in named and not named & {"sqlite3", "_sqlite3", "dbm", "shelve"}, (path, sorted(named))
