"""The edge's nginx.conf, the six Dockerfiles and compose.yml keep what their
comments and README state.

nginx.conf serves five static files from one docroot, answers 404 for every
other path, and proxies only the two routes test_containment reads. Each
Dockerfile's final stage carries the recipe label, and the edge's copies its
own nginx.conf. compose runs the front door on the offline provider and
publishes the port README's exposure row names.
"""
import re

import pytest

from test_containment import DOCKERFILES, README, REPO, SERVICES, _instructions, _locations, _row, _uncommented

NGINX = (REPO / "services/edge/nginx.conf").read_text(encoding="utf-8")
CODE = _uncommented(NGINX)
LOCATIONS = _locations(CODE)
DOCROOT = "/usr/share/nginx/html"
STATIC = {"= /", "= /favicon.svg", "= /app.js", "= /app.css", "= /attacks.json"}


def test_a_hash_or_a_quote_hides_no_directive_from_these_tests() -> None:
    """nginx starts a comment only at a `#` that begins a token, and a quoted
    string may hold one and run over lines; the tests that read this file do
    not follow quotes. The two readings agree while every comment has its line
    to itself and every quoted string opens at a token's start, closes on its
    line and holds no `#` or backslash."""
    plain = re.compile(r"""(?:[^#"'\\]|(?<=\s)"[^"#\\]*"(?=[\s;]))*""")
    assert all(ch == "\n" or " " <= ch <= "~" for ch in NGINX)
    for number, line in enumerate(NGINX.split("\n"), 1):
        assert line.lstrip(" ").startswith("#") or plain.fullmatch(line), (number, line)


@pytest.mark.parametrize("line, code", [("  # a; b on;", "  "), ("a on; # b", "a on; "), ("a on;# b", "a on;"), ("a {# b", "a {"), ("}# b", "}"),
                                        ("limit_req_log_level $host#; b on;", "limit_req_log_level $host#; b on;")])
def test_a_comment_starts_only_at_a_hash_that_begins_a_token(line, code) -> None:
    assert _uncommented(line) == code


def _directives(body: str) -> list[str]:
    return [d.strip() for d in body.split(";") if d.strip()]


def test_the_edge_declares_exactly_the_static_routes_the_catch_all_and_the_two_proxied_ones() -> None:
    assert set(LOCATIONS) == STATIC | {"/", "= /healthz", "= /v1/act"}, sorted(LOCATIONS)


def test_every_other_path_is_a_404_from_the_edge() -> None:
    assert _directives(LOCATIONS["/"]) == ["return 404"]


@pytest.mark.parametrize("name", sorted(STATIC))
def test_each_static_route_serves_only_from_the_docroot(name) -> None:
    body = _directives(LOCATIONS[name])
    assert f"root {DOCROOT}" in body, body
    allowed = re.compile(r"(root \S+|default_type \S+|try_files /index\.html =404)$")
    assert all(allowed.match(d) for d in body), body


def test_no_directive_lists_a_directory_or_serves_outside_the_docroot() -> None:
    assert not re.search(r"\b(?:alias|autoindex\s+on)\b", CODE)
    roots = set(re.findall(r"\broot\s+([^;]+?)\s*;", CODE))
    assert roots == {DOCROOT}, roots
    assert re.findall(r"\breturn\s+[^;]+;", CODE) == ["return 404;"]


def test_the_verdict_route_is_passed_through_unbuffered_and_never_cached() -> None:
    body = _directives(LOCATIONS["= /v1/act"])
    assert "proxy_buffering off" in body and "proxy_cache off" in body, body


def test_the_server_sends_no_version_and_no_etag() -> None:
    assert re.search(r"^\s*server_tokens\s+off\s*;", CODE, re.M)
    assert re.search(r"^\s*etag\s+off\s*;", CODE, re.M)
    assert not re.search(r"\b(?:server_tokens|etag)\s+on\b", CODE)


def test_the_menu_is_served_as_json() -> None:
    body = LOCATIONS["= /attacks.json"]
    assert "default_type application/json" in [" ".join(d.split()) for d in _directives(body)], body


def test_static_files_get_their_type_from_mime_types() -> None:
    assert re.search(r"^\s*include\s+/etc/nginx/mime\.types\s*;", CODE, re.M)
    assert re.search(r"^\s*default_type\s+application/octet-stream\s*;", CODE, re.M)


def _final_stage(path) -> list[tuple[str, str]]:
    steps = _instructions(path)
    last = max(i for i, (word, _) in enumerate(steps) if word == "FROM")
    return steps[last:]


@pytest.mark.parametrize("path", DOCKERFILES, ids=lambda p: p.parent.name)
def test_each_final_stage_stamps_the_image_with_its_recipe(path) -> None:
    stage = _final_stage(path)
    assert ("ARG", "RECIPE_SHA=unset") in stage, stage
    assert ("LABEL", "org.atl.recipe=$RECIPE_SHA") in stage, stage
    assert stage.index(("ARG", "RECIPE_SHA=unset")) < stage.index(("LABEL", "org.atl.recipe=$RECIPE_SHA"))
    # Exactly one of each: a later LABEL or ARG of the same name would win.
    assert [w for w, rest in stage if w == "ARG" and re.match(r"RECIPE_SHA\b", rest)] == ["ARG"], stage
    assert [w for w, rest in _instructions(path) if w == "LABEL" and "org.atl.recipe" in rest] == ["LABEL"], stage


def test_the_edge_image_carries_its_own_nginx_conf() -> None:
    copies = [rest for word, rest in _final_stage(REPO / "services/edge/Dockerfile") if word == "COPY"]
    assert "--chown=101:101 nginx.conf /etc/nginx/nginx.conf" in copies, copies


def test_the_front_door_runs_the_offline_provider() -> None:
    assert SERVICES["front-door"]["environment"]["AGENT_PROVIDER"] == "mock"


def test_the_published_port_is_the_one_readme_names() -> None:
    (published,) = re.findall(r"`(127\.0\.0\.1:\$\{ATL_PORT:-\d+\})`", _row("Exposure"))
    assert SERVICES["edge"]["ports"] == [f"{published}:8080"]
    default = re.search(r":-(\d+)\}", published).group(1)
    assert f"`ATL_PORT` overrides the host port when {default} is taken." in README


def test_every_path_nginx_writes_is_under_the_tmpfs() -> None:
    paths = re.findall(r"^\s*(?:pid|\w+_temp_path)\s+(\S+?)\s*;", CODE, re.M)
    assert len(paths) == 6 and all(p.startswith("/tmp/") for p in paths), paths


def _rows(code: str) -> list[tuple[str, str]]:
    """(enclosing blocks, directive) for every directive and block header, in order."""
    rows, path, words = [], [], []
    for token in re.findall(r'"(?:[^"\\]|\\.)*"|[{};]|[^\s{};"]+', code):
        if token == ";":
            rows.append((" > ".join(path), " ".join(words)))
            words = []
        elif token == "{":
            path.append(" ".join(words))
            rows.append((" > ".join(path[:-1]), path[-1] + " {}"))
            words = []
        elif token == "}":
            assert not words, words
            path.pop()
        else:
            words.append(token)
    assert not path and not words, (path, words)
    return rows


#: Every directive nginx.conf holds, in order, with the blocks around it. A
#: directive added, moved, changed or removed is recorded here as well,
#: knowingly: many of them (a real-ip header, a rewrite, an error page, an
#: include) would undo a control README states without touching the lines the
#: other tests read.
DIRECTIVES = [('', 'worker_processes 1'),
 ('', 'error_log /dev/stderr warn'),
 ('', 'pid /tmp/nginx.pid'),
 ('', 'events {}'),
 ('events', 'worker_connections 256'),
 ('', 'http {}'),
 ('http', 'access_log /dev/stdout'),
 ('http', 'server_tokens off'),
 ('http', 'client_body_temp_path /tmp/client_body'),
 ('http', 'proxy_temp_path /tmp/proxy'),
 ('http', 'fastcgi_temp_path /tmp/fastcgi'),
 ('http', 'uwsgi_temp_path /tmp/uwsgi'),
 ('http', 'scgi_temp_path /tmp/scgi'),
 ('http', 'include /etc/nginx/mime.types'),
 ('http', 'default_type application/octet-stream'),
 ('http', 'resolver 127.0.0.11 valid=10s ipv6=off'),
 ('http', 'upstream chain {}'),
 ('http > upstream chain', 'zone chain 64k'),
 ('http > upstream chain', 'server permissions:3000 resolve'),
 ('http', 'map $request_method $runs_key {}'),
 ('http > map $request_method $runs_key', 'POST $binary_remote_addr'),
 ('http > map $request_method $runs_key', 'default ""'),
 ('http', 'limit_req_zone $runs_key zone=runs:1m rate=12r/m'),
 ('http', 'limit_req_zone $binary_remote_addr zone=health:1m rate=60r/m'),
 ('http', 'server {}'),
 ('http > server', 'listen 8080'),
 ('http > server', 'client_max_body_size 64k'),
 ('http > server', 'add_header X-Content-Type-Options "nosniff" always'),
 ('http > server', 'add_header X-Frame-Options "DENY" always'),
 ('http > server', 'add_header X-Permitted-Cross-Domain-Policies "none" always'),
 ('http > server', 'add_header Referrer-Policy "no-referrer" always'),
 ('http > server',
  'add_header Content-Security-Policy "default-src \'none\'; script-src \'self\'; style-src \'self\'; connect-src '
  "'self'; img-src 'self'; font-src 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri "
  '\'none\'; form-action \'none\'; require-trusted-types-for \'script\'; trusted-types \'none\'" always'),
 ('http > server',
  'add_header Permissions-Policy "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), '
  'microphone=(), payment=(), usb=()" always'),
 ('http > server', 'add_header Cross-Origin-Opener-Policy "same-origin" always'),
 ('http > server', 'add_header Cross-Origin-Embedder-Policy "require-corp" always'),
 ('http > server', 'add_header Cross-Origin-Resource-Policy "same-origin" always'),
 ('http > server', 'etag off'),
 ('http > server', 'add_header Cache-Control "no-cache" always'),
 ('http > server', 'location = / {}'),
 ('http > server > location = /', 'root /usr/share/nginx/html'),
 ('http > server > location = /', 'try_files /index.html =404'),
 ('http > server', 'location = /favicon.svg {}'),
 ('http > server > location = /favicon.svg', 'root /usr/share/nginx/html'),
 ('http > server > location = /favicon.svg', 'default_type image/svg+xml'),
 ('http > server', 'location = /app.js {}'),
 ('http > server > location = /app.js', 'root /usr/share/nginx/html'),
 ('http > server', 'location = /app.css {}'),
 ('http > server > location = /app.css', 'root /usr/share/nginx/html'),
 ('http > server', 'location = /attacks.json {}'),
 ('http > server > location = /attacks.json', 'root /usr/share/nginx/html'),
 ('http > server > location = /attacks.json', 'default_type application/json'),
 ('http > server', 'location = /healthz {}'),
 ('http > server > location = /healthz', 'limit_except GET {}'),
 ('http > server > location = /healthz > limit_except GET', 'deny all'),
 ('http > server > location = /healthz', 'proxy_method GET'),
 ('http > server > location = /healthz', 'limit_req zone=health burst=10 nodelay'),
 ('http > server > location = /healthz', 'limit_req_status 429'),
 ('http > server > location = /healthz', 'proxy_pass http://chain'),
 ('http > server > location = /healthz', 'proxy_http_version 1.1'),
 ('http > server > location = /healthz', 'proxy_set_header Host $host'),
 ('http > server > location = /healthz', 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for'),
 ('http > server', 'location / {}'),
 ('http > server > location /', 'return 404'),
 ('http > server', 'location = /v1/act {}'),
 ('http > server > location = /v1/act', 'limit_except POST {}'),
 ('http > server > location = /v1/act > limit_except POST', 'deny all'),
 ('http > server > location = /v1/act', 'limit_req zone=runs burst=5 nodelay'),
 ('http > server > location = /v1/act', 'limit_req_status 429'),
 ('http > server > location = /v1/act', 'proxy_pass http://chain'),
 ('http > server > location = /v1/act', 'proxy_http_version 1.1'),
 ('http > server > location = /v1/act', 'proxy_set_header Host $host'),
 ('http > server > location = /v1/act', 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for'),
 ('http > server > location = /v1/act', 'proxy_buffering off'),
 ('http > server > location = /v1/act', 'proxy_cache off'),
 ('http > server > location = /v1/act', 'proxy_read_timeout 300s')]


def test_the_edge_holds_exactly_the_directives_its_table_states() -> None:
    assert _rows(CODE) == DIRECTIVES
