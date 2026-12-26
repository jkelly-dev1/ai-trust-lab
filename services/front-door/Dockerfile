# Front door for the AI Trust and Security Lab.
#
# The application source is not vendored into this repository. It is cloned at
# build time from its published repository at a pinned commit, so there is
# exactly one copy of the service and no second copy here to drift out of sync.

FROM alpine/git:2.47.2@sha256:062a01ad7a0eb17cff382bc5e26086b4d710e56dfdfdf001109a49b6d9bd378c AS source
ARG SERVICE_REPO=https://github.com/jkelly-dev1/typed-agent-service.git
# A pin must name a ref that still exists on the remote. After an upstream
# history rewrite, `git fetch` answers a vanished ref with "upload-pack: not
# our ref", and the pinned commit is then unbuildable from a clean clone. A
# dead pin stays invisible until someone builds without a cache, which the CI
# workflow does for every image.
# A pin moved only to repair a dead ref must land on a commit with the same
# src/routes/chat.ts schema the gate wrappers are written against
# (min(1).max(4000) and min(1).max(2000)), so nothing documented moves with
# it.
# The service has two lockfiles. This image installs the root
# package-lock.json, production dependencies only (`npm ci --omit=dev`,
# below); the web client's lockfile under web-ng/ is not installed.
ARG SERVICE_REF=2b911734049300cb72f75928f80c4f627b4401e2
WORKDIR /src
RUN git clone --quiet "$SERVICE_REPO" . \
 && git checkout --quiet "$SERVICE_REF" \
 && rm -rf .git

FROM node:22.24.0-alpine3.24@sha256:c61d3350ca158f233d0089b94230c2225bbad04cf25d7c7b9f7dd1a113ff8a75 AS deps
WORKDIR /app
COPY --from=source /src/package.json /src/package-lock.json ./
# Production dependencies only, then tsx alone as the runtime entry point.
# Installing the full dev tree here would bring in the TypeScript compiler,
# which in TypeScript 7 is a Go binary carrying HIGH findings of its own, for
# a compiler the running service never invokes.
RUN npm ci --omit=dev --no-audit --no-fund
# tsx is installed separately and globally. Adding it to the project tree
# makes npm re-resolve package.json and pull the whole dev tree back in,
# compiler included.
RUN npm install -g --no-audit --no-fund tsx@4.23.1

FROM node:22.24.0-alpine3.24@sha256:c61d3350ca158f233d0089b94230c2225bbad04cf25d7c7b9f7dd1a113ff8a75 AS runtime
# The base image lags the alpine security branch. The libcrypto3 and libssl3
# HIGH advisory concerns a QUIC server path this service never takes, but a
# fix exists, and a known-fixed advisory left in the artifact is not a
# defensible default; zlib and busybox (with busybox-binsh and ssl_client) are
# upgraded for the same reason.
# `apk update` fails when the index cannot be fetched; `apk add` alone warns and
# exits 0, which would ship the base image's releases unchanged.
RUN apk update && apk add --upgrade libcrypto3 libssl3 zlib busybox busybox-binsh ssl_client && rm -rf /var/cache/apk/*
WORKDIR /app
COPY --from=deps  /app/node_modules ./node_modules
COPY --from=deps  /usr/local/lib/node_modules/tsx /usr/local/lib/node_modules/tsx
COPY --from=source /src/package.json ./package.json
COPY --from=source /src/src         ./src

# The container listens on all interfaces inside its own network namespace.
# Restricting exposure to the loopback address is compose's job, on the host.
ENV NODE_ENV=production \
    AGENT_PROVIDER=mock \
    HOST=0.0.0.0 \
    PORT=3000

# npm is a build tool and this is a runtime image. npm's own bundled
# dependencies carry findings of their own, and none of them is the
# application's. The service starts with `node`, so none of this is reachable.
# corepack and yarn go too, because corepack ships with Node and can fetch and
# execute a package manager of its own.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
           /usr/local/lib/node_modules/corepack /usr/local/bin/corepack \
           /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

# Numeric form: the host cannot resolve an image-internal name, and compose
# pins the same 1000:1000 so the two cannot disagree.
USER 1000:1000
EXPOSE 3000

# The health check shows the pinned typed-agent-service process is alive and
# its port answers. It does not prove the service can route a request, that
# its own guardrails run, or that this container can be reached from the gate
# below it.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz >/dev/null 2>&1 || exit 1

# Invoke the package entry point directly. /usr/local/bin/tsx is a symlink,
# and COPY resolves it into a flat file whose relative imports then fail.
CMD ["node", "/usr/local/lib/node_modules/tsx/dist/cli.mjs", "src/index.ts"]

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
