# Egress hop for the AI Trust and Security Lab.
#
# The detector source is not vendored into this repository. It is cloned at
# build time from its published repository at a pinned commit, so there is
# exactly one copy of it and no second copy here to drift out of sync. Only
# wrapper.py is written here; it judges content with the component's code.

FROM alpine/git:2.47.2@sha256:062a01ad7a0eb17cff382bc5e26086b4d710e56dfdfdf001109a49b6d9bd378c AS source
ARG SERVICE_REPO=https://github.com/jkelly-dev1/ai-data-boundary-proxy.git
ARG SERVICE_REF=1b5b14d7f8b6f3167813fd4df274eef157942989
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

# No dependency install. The detector modules this hop imports are stdlib
# only. The component's requirements.txt carries pydantic, pydantic-settings,
# cryptography and pytest for its index, its erasure engine and its test suite, and none of
# those runs here. An image with nothing to install is one with nothing to
# patch.

# Only the detectors. The vector index, the erasure engine and the corpus are
# not used by this hop and are left behind.
#
# The files are named one by one, because copying the whole `boundary`
# package would also ship erasure.py, index.py, corpus.py, proxy.py and the
# rest. The dependency set is exactly these three. wrapper.py imports
# boundary.detectors, detectors.py imports boundary.models, and models.py
# imports only the standard library.
COPY --from=source /src/boundary/__init__.py  ./boundary/__init__.py
COPY --from=source /src/boundary/models.py    ./boundary/models.py
COPY --from=source /src/boundary/detectors.py ./boundary/detectors.py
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
