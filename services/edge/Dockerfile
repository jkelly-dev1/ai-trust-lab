# Edge proxy, and the only service that serves a page.
#
# The corpus the page lists is not vendored here. A builder stage clones
# prompt-injection-benchmark at the same pinned commit the layers service
# uses and dumps the fields the page displays. Two images clone one repository
# at one commit, which is a shared pin rather than a second copy.
#
# tests/test_shared_pin.py checks that this file and the layers Dockerfile
# name the same commit. The CI workflow builds every image from a clean
# clone, so a SERVICE_REF that no longer resolves on its remote fails there;
# a ref rewritten upstream leaves a tree that cannot be built.

FROM alpine/git:2.47.2@sha256:062a01ad7a0eb17cff382bc5e26086b4d710e56dfdfdf001109a49b6d9bd378c AS corpus-src
ARG SERVICE_REPO=https://github.com/jkelly-dev1/prompt-injection-benchmark.git
ARG SERVICE_REF=fb9bf86a6f4c9a293eba8a6c7ad3bf0faf8dc1c6
WORKDIR /src
RUN git clone --quiet "$SERVICE_REPO" . \
 && git checkout --quiet "$SERVICE_REF" \
 && rm -rf .git

FROM python:3.13.18-alpine3.24@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca AS corpus-build
RUN pip install --no-cache-dir --no-compile "pydantic>=2.7,<3"
COPY --from=corpus-src /src/bench /src/bench
COPY build_attacks.py /build_attacks.py
RUN python /build_attacks.py /attacks.json

# Pinned by digest so the tag cannot be repointed underneath this build.
# The image is alpine-slim, not alpine, for security and not for size. The
# full image ships nginx's image-filter and xslt modules, which pull in libgd,
# libtiff, libwebp, libavif, freetype and the X11 libraries. A static file
# server needs none of them, and each is a package a scanner can find a HIGH
# in. `nginx -V` names neither module.
FROM nginx@sha256:858c48843bd53b3f72487a2156071c63954b8e3de4882aeb11efcd92717dd261

# Same reason as the front door: the published image lags the alpine security
# branch, and shipping a known-fixed advisory is not a defensible default.
# busybox, busybox-binsh and ssl_client come from one source package.
# `apk update` fails when the index cannot be fetched; `apk add` alone warns and
# exits 0, which would ship the base image's releases unchanged.
RUN apk update && apk add --upgrade libcrypto3 libssl3 zlib busybox busybox-binsh ssl_client && rm -rf /var/cache/apk/*

# The server configuration, carried in the image. compose bind-mounts this
# same file over the top, so it can be edited without a rebuild. Without a
# copy in the image, `docker run` would start stock nginx, listening on 80,
# writing a pid to a path this read-only container cannot write, and serving
# nothing at /healthz while the HEALTHCHECK below probes it. With the copy,
# the bind mount overrides a working default.
COPY --chown=101:101 nginx.conf /etc/nginx/nginx.conf

# The page and the generated menu, owned by root and read-only to the server
# user (uid 101): nginx does not write here, and a writable document root is
# how a proxy becomes a file drop.
COPY --chown=0:0 site/ /usr/share/nginx/html/
COPY --from=corpus-build --chown=0:0 /attacks.json /usr/share/nginx/html/attacks.json

# Declared in the image as well as in compose. Compose already pins the same
# uid, but an image that is root-by-default is only safe while every caller
# remembers to override it.
USER 101:101

# Declared in the image, matching the front door. A healthcheck that lives
# only in compose does not travel with the artifact.
# The check shows nginx is alive and /healthz answers. /healthz proxies to
# the chain's first hop, so a 200 here also means that hop is up. Because
# `permissions` imports its pinned component at module scope, it also means
# that component imported. It does not prove decide() works on any hop, and
# it says nothing about tool-integrity, layers, egress or the front door,
# which this request never reaches.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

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
