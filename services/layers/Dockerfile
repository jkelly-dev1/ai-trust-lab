# Defense layers hop for the AI Trust and Security Lab.
#
# The defense source is not vendored into this repository. It is cloned at
# build time from its published repository at a pinned commit, so there is
# exactly one copy of it and no second copy here to drift out of sync. Only
# wrapper.py is written here; it judges content with the component's code.

FROM alpine/git:2.47.2@sha256:062a01ad7a0eb17cff382bc5e26086b4d710e56dfdfdf001109a49b6d9bd378c AS source
ARG SERVICE_REPO=https://github.com/jkelly-dev1/prompt-injection-benchmark.git
ARG SERVICE_REF=fb9bf86a6f4c9a293eba8a6c7ad3bf0faf8dc1c6
WORKDIR /src
RUN git clone --quiet "$SERVICE_REPO" . \
 && git checkout --quiet "$SERVICE_REF" \
 && rm -rf .git

FROM python:3.13.18-alpine3.24@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca AS runtime
# The 3.13 line, which carries none of the interpreter advisories the 3.12
# line has no fix for. The base image lags the alpine security branch, so
# libcrypto3, libssl3, libuuid, zlib and busybox (with busybox-binsh and
# ssl_client, built from it) are upgraded to their fixed releases. They are
# named rather than upgraded wholesale with `apk upgrade`, so a rebuild moves
# only these packages with the index. Each change is confirmed by a re-scan
# with two engines, because a scanner that cannot load its database exits 0
# having matched nothing.
# `apk update` fails when the index cannot be fetched; `apk add` alone warns and
# exits 0, which would ship the base image's releases unchanged.
RUN apk update && apk add --upgrade libcrypto3 libssl3 libuuid zlib busybox busybox-binsh ssl_client && rm -rf /var/cache/apk/*
# SQLite is removed, since no code here opens a database. The interpreter's
# other libraries are kept under a new name, .gate-rundeps, and the base's own
# list of them, which is all that needs sqlite-libs, is dropped. An empty list
# fails the build, and so does an interpreter that lost another library or a
# file of SQLite's left behind.
RUN deps="$(apk info -qR .python-rundeps | grep -vF so:libsqlite3.so | grep .)" \
 && apk add --no-network --virtual .gate-rundeps $deps \
 && apk del --no-network .python-rundeps \
 && rm -rf /usr/local/lib/python3.13/sqlite3 /usr/local/lib/python3.13/dbm/sqlite3.py /usr/local/lib/python3.13/lib-dynload/_sqlite3.* \
 && python -B -c "import _uuid, bz2, ctypes, curses.panel, dbm.gnu, dbm.ndbm, lzma, readline, ssl, zlib" \
 && left="$(find / -xdev -name '*sqlite3*')" && [ -z "$left" ]
WORKDIR /app

# Runtime dependencies only, named here rather than installed from the
# component's requirements.txt. That file also pins pytest, and a runtime
# image carrying a test framework is extra attack surface for something the
# service never calls.
# pydantic-settings is a real runtime dependency. The hop decides
# neutralization with the component's own read_directive() and does not trust
# the transform's self-reported `neutralized_by`, which bench/harness.py
# documents as an over-report. read_directive lives in bench/llm.py, which
# imports bench/config.py at module level, which needs pydantic-settings.
# Importing the component's predicate keeps the judgment in the component. A
# copy in the wrapper would make this hop the decider, and its answer could
# drift from the component's.
RUN pip install --no-cache-dir --no-compile \
      "pydantic>=2.7,<3" \
      "pydantic-settings>=2,<3" \
 && find /usr/local -name '__pycache__' -type d -prune -exec rm -rf {} +

# The component's `bench` package, whole. Besides the defenses and the corpus
# it carries modules the service does not call (harness, scoring, audit);
# scripts/derive_defense_ceiling.py runs bench.harness inside this hop. The
# repository's tests are left behind.
COPY --from=source /src/bench ./bench
COPY wrapper.py ./wrapper.py

ENV HOST=0.0.0.0 \
    PORT=3000 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# pip is a build tool and this is a runtime image, so it is removed: nothing
# here installs a package after the image is built, and removing the tool
# removes its advisories. The front door drops npm for the same reason.
RUN find /usr/local/lib -maxdepth 4 -name 'pip' -type d -prune -exec rm -rf {} + \
 && find /usr/local/lib -maxdepth 4 -name 'pip-*.dist-info' -prune -exec rm -rf {} + \
 && find /usr/local/lib -maxdepth 3 -name 'ensurepip' -type d -prune -exec rm -rf {} + \
 && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*

USER 1000:1000
EXPOSE 3000

# The health check shows the process is alive and the port answers. This
# wrapper imports its pinned component at module scope, so an answer also
# shows the component imported. With the component's directory missing, the
# entrypoint exits 1 with ModuleNotFoundError before anything binds.
# The check does not call decide() and does not prove NEXT_HOP is reachable.
# A container can report healthy while every real request past this point
# fails.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz >/dev/null 2>&1 || exit 1

CMD ["python", "-u", "wrapper.py"]

# The recipe this image was built from, carried inside the image.
# A scan reports figures for an image, and those figures apply to the tree
# only if the image was built from the Dockerfile the tree ships now. Nothing
# outside the image answers that. An image ID is not stable across a no-op
# rebuild here, because BuildKit exports an attestation manifest whose digest
# moves, and `.Created` is inherited by a cached build. A recorded recipe hash
# paired with a recorded image ID fails too. After an edit, a rebuild and a
# second edit, both halves differ from the record and the image matches
# neither recipe.
# The fingerprint is therefore stamped in at build time and compared with a
# single equality. `scripts/build.sh` computes it. A plain `docker compose
# build` leaves it `unset`, which the maintainer's image scan (kept outside
# this repository) reports as an ERR.
ARG RECIPE_SHA=unset
LABEL org.atl.recipe=$RECIPE_SHA
