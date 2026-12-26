# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately, rather than through public
issues or pull requests.

Preferred channel: GitHub's private vulnerability reporting for this
repository, the "Report a vulnerability" button on the Security tab. It opens a
private advisory visible only to the maintainer.

The aim is to acknowledge a report within 5 business days and to share a
resolution or mitigation plan within 30 days. Timelines may vary, as this is
maintained in personal time.

Please include enough detail to reproduce the issue: the affected file,
endpoint or container control, the commit, the steps you took, and the impact
you observed.

## What this repository holds

This is the deployment and composition layer for a lab. It carries no
application service source: all five services are cloned at build time from
their own published repositories at pinned commits, and no copy of them lives
here. The sixth container, the edge, is stock nginx with this repository's
configuration and page. It is not empty of code, though, and the list below is
the one place that says what it owns. A defect in a cloned service belongs to
that service's repository, and everything in this list belongs here.

- `compose.yml`: the containment settings, and the private per-hop networks
  that enforce the request path
- `services/edge/nginx.conf`: the proxy configuration
- the six `Dockerfile`s: the image builds, including the pinned clone refs
- the four gate wrappers, `services/*/wrapper.py`, 6826 lines by `wc -l`.
  Each is an `http.server` front for a component it imports and does not
  modify. The component's detection drives the verdict; the wrapper also
  enforces the limits of the hop below it and refuses what it cannot screen or
  read. The four are the largest body of code of this repository's own that
  runs in the stack, and an attacker's request reaches them as it was sent:
  the edge passes the body of `POST /v1/act` on unread. Upstream cannot fix a
  defect in them.
- `services/edge/site/`: the page, `index.html`, `app.js`, `app.css` and
  `favicon.svg`. It is the part that runs in a visitor's browser, it is
  written here and cloned from nowhere, and `README.md` makes a security claim
  about it (that nothing builds markup from data). An XSS in `app.js` is a
  defect in this repository.
- `services/edge/build_attacks.py`: run in a builder stage, it dumps the
  pinned corpus to the JSON the page reads
- `tests/`, 16538 lines by `wc -l tests/*.py`, including the stub harness that
  decides what the suite is allowed to depend on
- `scripts/derive_defense_ceiling.py`: it derives two figures `README.md`
  publishes, so a defect in it is a defect in those figures
- `scripts/measure_corpus.py`: it derives the corpus counts `README.md`
  publishes, by sending all 52 payloads through the running chain
- `docs/`: `egress-readings.md`, what the egress gate reads, refuses and does
  not catch, and `surviving-instructions.md`, how an instruction that survives
  the defenses is judged; both are published claims like those below
- `README.md`, `SAMPLE_RUN.md` and this file: a published claim the evidence
  does not support is a defect in this repository like any other
- `scripts/build.sh` and `scripts/recipe_hash.sh`: the build stamps each image
  with the hash of the recipe that produced it. The hash covers the Dockerfile
  and every local file it copies in (the four `wrapper.py`, the edge's
  `nginx.conf`, the whole of `site/` and `build_attacks.py`), each file by its
  mode and content, each directory by its mode, and a symlink by what it points
  to and by its target text, and a `.dockerignore` in the context, so an edit
  to what an image ships moves the stamp.

  `COPY --from=` sources are excluded because the build makes them by
  instructions already inside the hashed Dockerfile text: a clone pinned by
  `ARG SERVICE_REF`, a package install, or the hashed `build_attacks.py`;
  `build.sh` refuses a compose build block other than the service's own
  directory and Dockerfile, so no build arg can override that pin, and
  `recipe_hash.sh` refuses a bind mount of the context (a `RUN --mount` of type
  bind, the default, without `from=`) and a heredoc.

  `recipe_hash.sh` is the single definition, so anyone who clones this
  repository can recompute a stamp and compare it against the `org.atl.recipe`
  label on a built image, from a checkout with the same file modes as the tree
  the image was built from.

  Git records only whether a file is executable and a checkout takes the other
  bits from the cloner's umask, so a clone made under umask 022 gives 644 where
  one made under 002 gives 664, and a different stamp.
- `.github/workflows/ci.yml`: the CI workflow, which runs the suite, then builds
  and starts the stack
- `.github/dependabot.yml`: what keeps the actions CI uses, and pytest, current
- `GITHUB_DESCRIPTION.txt` and `GITHUB_TOPICS.txt`: what the repository's page
  on GitHub says of it
- `LICENSE` and `.gitignore`

No file in this list names a path outside this repository. To check it, search
what git tracks for a path that leaves the checkout: an absolute path under a
home or work directory, or a climb above the repository's top folder. The
search returns nothing. One check of the text is not here: the maintainer's
scan script, which compares the CVE and package rows of `README.md` with a
fresh scan.

This list is meant to be exhaustive. The Scope section below points at it
instead of repeating it, so the two cannot disagree about where a defect
should be reported. Anything missing from the list therefore reads as out of
scope. If you find something this repository owns that is not named above,
that omission is itself a defect worth reporting.

The phase 3 configuration runs the front door on a deterministic offline
provider, so no model API key exists in it. Provider credentials arrive with a
later phase, supplied by the operator at runtime and never committed.

## Supported versions

This is a personal portfolio and research project. Only the latest commit on
the `main` branch is supported. There are no maintained release branches and
no backports.

## Scope

The lab exists to be attacked, so the boundary needs a clear statement. What
follows describes the phase this repository is in, and it will be replaced
when the production host arrives.

The service runs on loopback and has no public route, so there is no live
target to test against. A public address, a written testing scope and a safe
harbor statement are planned together with that host. Reports that are useful
today are about this repository read as source, which means the files listed
under "What this repository holds" above.

Any address not published in this repository belongs to somebody else, and
testing it is out of scope.
