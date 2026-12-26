#!/usr/bin/env bash
# Build every image, stamping each with the hash of the recipe that built it.
#
# Use this in place of `docker compose build`. It differs in three ways. It
# passes RECIPE_SHA, so each image carries `org.atl.recipe`, and the
# maintainer's image scan, kept outside this repository, can answer "was this
# image built from the Dockerfile in the tree right now" with a single
# equality. The build uses no cache, so the packages a Dockerfile upgrades
# are today's. And it refuses a configuration the stamp would not describe.
#
# A plain `docker compose build` still produces a running stack. The
# label is then `unset`, and the scanner reports that as an ERR instead of
# treating the figures as current.
#
#   bash scripts/build.sh              # all six
#   bash scripts/build.sh layers edge  # just these
set -uo pipefail
CDPATH='' cd -- "$(dirname -- "$0")/.." || exit 1   # an exported CDPATH would pick another directory

# One definition, sourced. The scanner sources the same file.
. scripts/recipe_hash.sh                  # the cd above put us at the repo root

services=("$@")
if [ ${#services[@]} -eq 0 ]; then
  # The service list comes from compose.yml, the same source the scanner
  # reads. A hardcoded list here would be a second copy of "which services
  # exist" that could disagree with the scanner's.
  mapfile -t services < <(grep -oE '^[[:space:]]*image:[[:space:]]*ai-trust-lab/[^[:space:]]+' compose.yml \
      | sed -E 's/.*image:[[:space:]]*ai-trust-lab\///; s/:.*//' | sort -u)
  if [ ${#services[@]} -eq 0 ]; then
    echo "  ERR   no ai-trust-lab images found in compose.yml"; exit 1
  fi
fi

# The stamp is the hash of services/<svc>/Dockerfile and what it copies, so
# compose must build exactly that: its own directory as the context, that
# Dockerfile, and nothing else. A build arg, a target, another context or a
# platform would build an image the stamp does not describe, so each is refused
# here, read from compose's own resolved configuration.
# Compose's own environment, which holds the shell's variables and those of an
# .env file, is where DOCKER_DEFAULT_PLATFORM is read.
if ! environment="$(docker compose config --environment)"; then
  echo "  ERR   docker compose config --environment failed; the platform cannot be read"; exit 1
fi
if [[ $'\n'"$environment" == *$'\nDOCKER_DEFAULT_PLATFORM='[!$'\n']* ]]; then
  echo "  ERR   DOCKER_DEFAULT_PLATFORM is set, and the recipe stamp does not name a platform; unset it"; exit 1
fi
if ! config="$(docker compose config --format json)"; then
  echo "  ERR   docker compose config failed; the build blocks cannot be read"; exit 1
fi
if ! printf '%s' "$config" | python3 -c '
import json, os, sys
services = json.load(sys.stdin)["services"]
bad = 0
for svc in sys.argv[1:]:
    want = {"context": os.path.join(os.getcwd(), "services", svc), "dockerfile": "Dockerfile"}
    got = services.get(svc, {}).get("build")
    if got != want:
        print(f"  ERR   {svc}: compose builds {got!r}, not {want!r}; the recipe stamp would not describe that image")
        bad = 1
    if services.get(svc, {}).get("platform"):
        print(f"  ERR   {svc}: compose sets a platform, which the recipe stamp does not name")
        bad = 1
sys.exit(bad)
' "${services[@]}"; then
  exit 1
fi

fail=0
for svc in "${services[@]}"; do
  df="services/$svc/Dockerfile"
  if [ ! -f "$df" ]; then
    echo "  ERR   no Dockerfile at $df"; fail=1; continue
  fi
  # A hash that could not be computed is an error, not an empty hash.
  # `recipe_hash` refuses when a Dockerfile copies a file that is not on
  # disk. Its status is checked here, so the image is never stamped with an
  # empty label that would surface later as an unexplained mismatch.
  if ! sha="$(recipe_hash "$df")" || [ -z "$sha" ]; then
    echo "  ERR   $svc: could not compute a recipe hash (see above)"; fail=1; continue
  fi
  echo "==> $svc  recipe ${sha:0:16}"
  # --no-cache: each Dockerfile's `apk add --upgrade` line names packages to
  # take at their newest fixed release, which only a layer built today does;
  # a cached layer keeps the releases of the day it was first built.
  if ! docker compose build --no-cache --build-arg "RECIPE_SHA=$sha" "$svc"; then
    echo "  ERR   $svc failed to build"; fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  echo
  echo "INCOMPLETE -- at least one image did not build. Do not scan or quote"
  echo "figures until every one does."
  exit 1
fi
# The final message is verified by reading each label back. If a
# final-stage `ARG RECIPE_SHA` is missing, `docker compose build` warns on
# stdout and still exits 0, so the build status alone cannot show it.
for svc in "${services[@]}"; do
  img="$(grep -oE "ai-trust-lab/$svc:[^[:space:]]+" compose.yml | head -1)"
  lbl="$(docker image inspect "$img" \
          --format '{{index .Config.Labels "org.atl.recipe"}}' 2>/dev/null)"
  if ! want="$(recipe_hash "services/$svc/Dockerfile")" || [ -z "$want" ]; then
    echo "  ERR   $svc: could not recompute its recipe hash to verify against"
    fail=1; continue
  fi
  if [ "$lbl" != "$want" ]; then
    echo "  ERR   $svc built but its org.atl.recipe label is '${lbl:-missing}',"
    echo "        not ${want:0:16}. The ARG/LABEL pair may be in the wrong stage."
    fail=1
  fi
done
if [ "$fail" -ne 0 ]; then
  echo; echo "INCOMPLETE -- at least one image is not stamped with its recipe."
  exit 1
fi

echo
echo "Built ${#services[@]} image(s), each VERIFIED to carry its recipe hash."
echo "Containers still run the image they were CREATED from, so recreate them:"
echo "    docker compose up -d --force-recreate"
