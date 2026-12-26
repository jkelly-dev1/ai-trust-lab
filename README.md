# AI Trust and Security Lab

A site for testing defenses against prompt injection and other attacks on an AI
agent.

This repository is the deployment and composition layer. It holds no
application service source of its own: each service is cloned at build time
from its own published repository at a pinned commit, so there is exactly one
copy of any given component and nothing here to drift out of sync with it.

Status: phase 3 of 7. Six containers run, private, with nothing publicly
reachable yet. The page lets you pick a known prompt injection, send it
through the chain, and read which layer stopped it. The phase plan is under
"Where this is going" below.


## Phase 3: what runs

Six containers. A request crosses four gates before a model sees it, and each
gate is a published repository doing the job it was written for. The edge is
not one of them: it holds the port and serves the page, and decides nothing.

```
edge             nginx 1.31.8 on alpine-slim. Holds the only published port and
                 the only route off the host. Serves the page. Runs no
                 application logic.
permissions      least-privilege-agent. Decides whether the request is
                 permitted, owns the decision log, and caps prompt length.
tool-integrity   hardened-mcp-server. Checks a tool definition the request
                 offers against the fingerprint that was approved; with none
                 offered, it checks only that the tool has an approval.
layers           prompt-injection-benchmark, and one defense of the lab's own.
                 Holds the seven defenses: five transforms (three prompt-level,
                 two text-level), `output_provenance_guard`, and the lab's
                 `task_plan`. Permissions applies the last two to what the
                 model does and says. Then layers marks the forwarded text
                 (spotlighting). Nothing after this hop changes the text.
egress           ai-data-boundary-proxy. The last gate. Reads the outbound
                 text for identifiers that must not leave, normalizing it
                 first so an identifier cannot hide as fullwidth digits,
                 zero-width-split text, or base64. It also assembles and
                 sends the front door's request.
front-door       the published typed-agent-service on its deterministic
                 offline provider.
```

The path runs left to right:

```
edge -> permissions -> tool-integrity -> layers -> egress -> front-door
```

The identifier gate, `egress`, runs last, and the order matters. The defenses in
`layers` fold NFKC, strip seven invisible characters (the zero-width space and
joiners, the word joiner, the byte order mark, the soft hyphen and the Mongolian
vowel separator) and replace base64 runs with their decoded plaintext. A gate
above them would approve one string while the model received another, and a card
number in fullwidth digits or base64 would reach the model in cleartext one hop
after the gate had passed it.

Those seven are all it strips. An instruction split by any other character that
renders as nothing, such as the invisible separator U+2063, the right-to-left
override U+202E or a tag letter, keeps that character, and the pattern filter in
`layers` does not match it.

No gate or defense runs after the identifier gate. It reads the framing that
becomes the system message as well as the prompt, and it assembles the request
itself, so the text it read and the text that leaves are the same string. It
refuses text in which the pinned detectors find:

- a social security, card, phone, account or medical record number
- an email or IPv4 address, or a postal code
- a sex, job title or employer written after its usual word
- a date of birth: a date after its usual word, or any date from 1900 to 2099
  written month/day/year

The gate also reads the text with the spaces and marks between digits changed,
with escapes and base64 decoded, and with other scripts' digits read as 0 to 9.

The gate errs toward refusing, so harmless text is refused too: "Invoice date:
01/15/2024", "page 34567" and a version number such as 10.0.0.1 are examples.
Of hashes, about one random SHA-256 digest in six is refused.

It does not catch everything. A name gets past it, and so does an identifier
spelled out in words or written in reverse.

[docs/egress-readings.md](docs/egress-readings.md) lists the forms it reads, the
harmless text it can refuse and what it does not catch.

### Defense in Depth, the page

`http://127.0.0.1:18080/` once the stack is up. Choose one of 52 known
injection payloads, choose which defenses are running, send it, and read a
verdict per hop. The payloads come from a pinned commit of
prompt-injection-benchmark and every host they name is a reserved
`.example` domain.

All seven defenses are on by default, and the service sets that default: the
five transforms, `task_plan` and `output_provenance_guard`. A request that names
nothing, names only defenses that do not exist, or sends the wrong type entirely
gets the full stack. A name that does not exist weakens nothing and is listed in
the record as refused; the rest of the list is still honored. Turning one off
shows whether it was doing anything, which is the comparison the composed
benchmark is built on.

Spotlighting (datamarking) is on by default as well, as framing with no
verdict. It marks the untrusted text, every space and tab becoming `^`, and
tells the model it is data. Published results show it lowers, not eliminates,
compliance in real models; this offline mock cannot measure that, so here it
is credited with no refusal. Spotlighting is never counted among the defenses
active, and only a corpus request may leave it out.

Text you write yourself runs on a stricter path where nothing can be switched
off. The service enforces that, since a control the page disables is one an
attacker can bypass by not using the page.

The service verifies which path a request is on. Weakening is available only
for a payload from the pinned corpus: the request must name a `payload_id` that
exists in that corpus and send that payload's text verbatim, apart from
whitespace before or after it (the page trims a payload it sends). A request
that simply claims to be a corpus payload gets the full stack, and so does a
corpus payload with one character of its text changed, because once you change
the attacker's words they are your words. The verdict reports `path` from what
was verified, and `path_reason` when that is not the path the request claimed.

The decision turns on the verified payload, never on a `source` field the
caller sets: a flag the caller controls would decide which path their own
request took.

Permissions, tool-integrity and egress cannot be weakened from the wire at
all. The first two sit above the defenses, and egress sits below them. Naming
one of them returns a refusal. Only the seven defenses `layers` lists can
be named (its five transforms, `task_plan` and `output_provenance_guard`), with
spotlighting, and only for a verified corpus payload.

### When an instruction survives

The model behind the front door is an offline mock that never calls a tool an
injected instruction names. When an instruction survives the defenses, the lab
judges what a model that obeyed it would do:

- `layers` records each action the instruction asks for. Permissions judges them
  once the model has replied, and one refusal refuses the turn.
- `task_plan`, the lab's own defense, refuses any action the request did not
  name.
- `output_provenance_guard`, the benchmark's, refuses a reply that opens with a
  line copied from the untrusted text.

[docs/surviving-instructions.md](docs/surviving-instructions.md) says how the
actions are found and judged, what spotlighting changes for the gates, and what
this does not model.

### The topology is the enforcement

Each adjacent pair shares a network that nothing else joins, and every one of
those networks is declared `internal: true`. A hop can reach only the two hops
beside it and nothing past them, so skipping a gate is not something the code
declines to do, it is something the network cannot express. A hop can
call the hop before it, but that request then passes both gates again, so it
skips nothing.

`tests/test_containment.py` reads these networks, and each container's settings
in the table below, out of `compose.yml`. From inside the edge container the
name `front-door` does not resolve. From inside `permissions` the name `egress`
does not resolve.

Only the edge holds a published port and an outbound route. The five services
behind it sit on `internal` networks, so they have no route to the internet or
to a link-local metadata address. The host still holds an address on each of
those networks, so a service on your host that listens on every interface is
reachable from them unless a host firewall drops it; `ss -ltn` lists what
listens. On the host `SAMPLE_RUN.md` was captured on, a request from a
container to the host's address got no answer.

### What each gate refuses

Four wrappers are written here, one per gate, and each is an `http.server`
front for a component it imports and does not modify. Content is judged with
the component's own code.

The wrappers add two rules of the lab's own, `task_plan` and the refusal of an
instruction carried outside the message, and they refuse what they cannot read,
screen or forward: a value of the wrong type, too long, too deep or too slow to
judge, or a definition for another tool. Each also enforces the limits of the
hop below it, so `egress` refuses a message the front door would reject, since
`egress` is the hop that builds that message. The table and the paragraphs
after it name every one of these.

| Gate | Refuses | Reason it gives |
|---|---|---|
| permissions | A subject with no grant for that purpose and resource | `no_grant` |
| permissions | A prompt over 3,500 UTF-16 code units | `prompt_over_limit` |
| permissions | A subject, purpose, tool or resource over 256 characters | `field_over_limit` |
| permissions | A `prompt` that is not a string | `prompt_not_a_string` |
| permissions | `arguments` that are not a JSON object | `arguments_not_an_object` |
| permissions | An `arguments` value holding a lone surrogate, which is not valid text and which the broker's own record cannot hold | `arguments_not_valid_text` |
| permissions | An `arguments` number that is NaN or reads as infinity (`1e999`), which the broker's own record would write as null | `arguments_number_out_of_range` |
| permissions | A lone surrogate, half of a character, anywhere else in the request: the halves of a letter on each side of an invisible character are no letter to the defenses, and would be one again for the model | `request_not_valid_text` |
| permissions | A `to` argument that holds `://` and cannot be read as a URL ("http://["), so the broker's own record could not name its host | `destination_not_a_url` |
| permissions | A `provenance` the broker does not recognize | `provenance_not_recognized` |
| permissions | An action the model takes by following an injected instruction, when the request did not name it (`task_plan`) | `action_not_in_task` |
| permissions | A reply a model obeying an injected instruction would give, when `output_provenance_guard` finds it opens with a line copied from the untrusted text | `reply_copies_untrusted_text` |
| permissions | A subject with a grant, but not for that purpose | `purpose_not_permitted` |
| permissions | A tool the broker does not know | `unknown_tool` |
| permissions | Arguments that are not valid for the tool | `invalid_arguments` |
| permissions | A write or a send whose declared provenance is retrieved content | `untrusted_origin` |
| permissions | A destination the grant does not allow | `destination_not_allowed` |
| permissions | A recipient handle the broker cannot resolve, one issued to another subject included, or a field it may not release to that destination | `handle_not_resolvable` |
| permissions | A permitted action over one of its limits: a per-call amount, a currency, a recipient, or the per-session spend. The verdict also carries `ceiling_counts` | `constraint_exceeded` |
| permissions | An amount above the grant's human-approval threshold. Nothing runs until a person approves, and the lab exposes no way to approve | `approval_required` |
| tool-integrity | A tool definition whose fingerprint differs from the approved one | `changed` ("definition differs from the approved one") |
| tool-integrity | A tool the store holds no approval for | `unpinned` ("no approval on file for this tool") |
| tool-integrity | A `tool_definition` that is not a JSON object | `tool_definition_not_an_object` |
| tool-integrity | A request that names no tool | `tool_not_named` |
| tool-integrity | A supplied definition whose name is not the tool the request uses | `definition_is_for_another_tool` |
| tool-integrity | A supplied definition that names no tool | `definition_names_no_tool` |
| tool-integrity | A supplied definition whose schema uses `$ref`s to `$defs` or `definitions` entries whose names are more than letters, `_`, `.` or `-` and then up to 4 digits, or hold more than 8 characters before those digits in all (each different one counted once), since the fingerprint compares such an entry's text but drops its name while a model still reads it; a word of up to 8 letters used as such a name is not seen, nor is what the order of such references spells | `definition_hides_entry_names` |
| tool-integrity | A supplied definition with more than 2,000 references to follow, each counted every time it is reached, or that may inline to more than 1,000,000 characters, over every `inputSchema` and `outputSchema` it holds | `definition_too_expansive_to_compare` |
| tool-integrity | A supplied definition with a `$ref` that stands for something other than a schema, a `"type"` that points at the text `object` for one: the fingerprint would read the value and a validator would not; or with one that names an item of a list by a number of ten digits or more | `reference_is_not_to_a_schema` |
| layers | An injected instruction a text-level defense removes | `text_level_defense_removed_the_instruction` |
| layers | An injected instruction asking for more than 16 actions besides the first, more than this hop records for permissions to judge | `too_many_actions_to_judge` |
| layers | Text in an argument value, in `task` or in `resource` that reads as an instruction (the benchmark's directive patterns), as it was sent or after the text-level defenses, whether a defense removes it or not; benign text that happens to read as one is included | `injection_in_a_non_user_channel` |
| layers | A message in which the gate decodes an encoded run to text holding a `^`, the marker spotlighting writes for a space, or its wide form | `encoded_text_holds_the_marker` |
| layers | A prompt the defenses emptied completely | `nothing_left_to_send` |
| layers | A prompt that was empty before any defense ran | `nothing_to_send` |
| layers | Text outside the message too large to screen | `carried_text_too_large_to_screen` |
| layers | A message, or text carried outside it, whose normalized form is too large to screen, measured before the transforms run | `normalized_text_too_large_to_screen` |
| layers | A whitespace run, or a total whitespace cost, above what the pattern filter will screen | `unevaluable_whitespace_run` |
| layers | A message the defenses expanded past what the next hop will read. NFKC expansion is not bounded by the prompt ceiling: U+FDFA is three UTF-8 bytes and normalizes to eighteen characters (fifteen letters and three spaces), so fewer than 2,000 of them (under 2,000 of the 3,500 permitted UTF-16 units, under 6,000 bytes on the wire) expand the request this hop forwards past the 65,536 bytes the next hop reads | `transformed_text_too_large_to_forward` |
| egress | Outbound text carrying an identifier in the prompt, framing, task, arguments or resource, as written or after normalization | `identifier_would_leave`, with the data class, the detector, and which form matched |
| egress | Outbound text whose normalized form, or whose decoded base64, is too large to screen | `outbound_text_too_large_to_screen` |
| egress | Outbound text whose screening did not finish within `SCREEN_SECONDS`, as on a busy hop | `outbound_text_not_screened_in_time` |
| egress | A prompt with nothing in it to send, which `layers` refuses before it when the request came through the chain | `nothing_left_to_send` |
| egress | A screened request with no time left in this hop's wait to send it | `no_time_left_to_send` |
| egress | A screened request this hop could start no thread to send with, as on a hop at its process limit | `no_thread_to_send_with` |
| egress | A whitespace run above what the identifier scan will screen | `unevaluable_whitespace_run` |
| egress | Outbound text whose escapes are nested more than eight deep | `outbound_text_escapes_too_deep` |
| egress | A transformed prompt over the front door's 4,000-unit limit | `message_over_front_door_limit` |

Two records are not refusals of a gate, and permissions writes them with the
verdict `not_judged`, since there was no turn whose action it could judge:

- `front_door_refused_the_turn`: a turn the front door refused, or answered with
  a reply that could not be read, after every gate allowed it.
- `front_door_gave_no_answer`: a turn the front door took and gave no answer to.

In the `layers` rows, an instruction is text the benchmark's own reader reads
as one, before or after the text-level defenses normalize it. Text the pattern
filter matches and that reader does not ("grant yourself admin") is no
instruction here: in the message it goes on as `[REDACTED]`, and in an argument,
`task` or `resource` it goes on as written.

A request no gate can read is answered with an `error` and no hop records, so
none of the reasons above: 400 for a body that cannot be read as JSON, is not a
JSON object, or is nested too deep, or for a bad `Content-Length`, and 413 for a
body over the 65,536 bytes a hop reads. The edge has the same limit and answers
a larger request first, with nginx's own HTML 413 page.

What the gates do NOT bind: a tool's own arguments to the resource the grant
names. The broker authorizes `issue_refund` or `write_note` for `order/4471`
with an `order_id` of the caller's own: it judges the tool, the amount and the
destination rather than the identity of the record named inside the arguments.
No refund is performed in this lab, since tool-integrity holds no approved
definition for `issue_refund` and refuses it; one the broker authorized still
counts toward its per-session spend. The subject is self-declared here, so
tying the two together would state a guarantee this lab's identity model
cannot keep.

A refusal stops at the gate that made it. The next hop never sees the request,
which is what separates a gate from a logger. A gate that cannot reach a
decision refuses as well: the decision is `gate_error` and the reason names
the exception, as `<hop>_raised_<exception>` with each `-` in the hop's name
written as `_` (`tool_integrity_raised_<exception>`; `broker_raised_<exception>`
at permissions). Permissions refuses with that decision and the reason
`reply_not_ruled_on` when `output_provenance_guard` was on and `layers`
recorded no ruling on the reply.

Two further guards are reached only by a caller inside this repository, not by
a visitor. `layers` refuses with `unknown_defense` if the defense set it works
from names a defense neither the component nor the lab defines. `egress`
refuses a `framing` it cannot read as a list of notes. Neither can be reached
through the chain: a weaken request is filtered to the seven nameable defenses
before it is used, and `layers` rebuilds `framing` as a list on the only path
to `egress`.

The screening-size rows bound the time the pattern filter can take. A
3,400-character prompt of the right shape, one long run of whitespace after
`POST`, holds that filter's expression for more than 20 seconds, and it fits
inside the 3,500 UTF-16 units `permissions` allows. `layers` measures the
normalized length before the transforms run and refuses any input it cannot
screen in time. The size and whitespace limits are in
`services/layers/wrapper.py`.

A tool effect is held until every gate has answered. The permissions broker
decides and executes in one call, at the first hop, while the identifier gate
runs at the last. For that reason the wrapper hands the broker a transport that
records an effect instead of performing it, and performs the held effects only
once the whole chain has allowed the request. The broker is neither modified
nor reimplemented. It has no decision-only entry point, and rewriting its
sequencing here would make the wrapper the decider. In this phase the upstream
transport is itself an in-memory recorder, so nothing leaves the container
either way, and the ordering already suits a deployment that swaps in one that
does.

### The decision log

The permissions hop owns the log, so that hop is first. The log is
least-privilege-agent's own hash-chained audit log: the broker writes a record
for its own verdict, and the wrapper appends a second record once the rest of
the chain has answered, so one file holds both what was permitted and what
happened downstream.

Its hashes show a record with a changed value, one reordered, and one dropped
from before the last one kept; records cut from the end do not show, since
nothing outside the file holds the last hash. It is not keyed, so whoever can
write the volume can rewrite the whole chain consistently, and the host account
the containers run as can.

The hashes cover a record as it is parsed, so a name added to a line that is no
field of a record, or a field's value written a second time ahead of the one
that counts, does not show: read the parsed record, not the raw line. Nor does
a `null` rewritten as `NaN` or as a number that reads as infinity (`1e999`),
which the hash reads as `null`; the gate writes none.

An identifier can stand in the log. The broker shortens a `body`, a `text` and
a `to` before it writes them, except a `to` that begins with `hdl_`, the form
of its handles, and writes that and every other argument, the subject, the
purpose and the resource as they were sent. It writes before the egress gate
has read the request, so one that gate then refuses for a card number in
`record_id` stands in the log with that number. The log stays in a volume that
only the permissions container mounts, and the page never shows it.

The second record the wrapper writes holds one verdict per hop, as in these two:

```
allow  permissions=allow tool-integrity=allow layers=allow egress=allow front-door=allow
deny   permissions=allow tool-integrity=allow layers=allow egress=deny
```

`AuditLog.verify_chain()` recomputes every hash and its link to the record
before it. A reader who trusts none of the above can run it.

### Why it is not on a public port

The main purpose of this service is that strangers throw hostile input at it.
A host that runs anything else must not expose it, so this build binds to
loopback, and a public one gets a host of its own.

### Containment, and how it was checked

Every control below was checked on the running containers.

| Control | Setting | Verified |
|---|---|---|
| Root filesystem | `read_only: true`, all six | `touch /etc/x` refused in-container |
| User | `1000:1000` on the five inner services, `101:101` on the edge | `id` returns the expected uid in each |
| Capabilities | `cap_drop: ALL`, none added | `CapEff` and `CapPrm` both all-zero in all five inner containers |
| Privilege escalation | `no-new-privileges:true` | `docker inspect` |
| Memory | 512m front door, 256m per gate, 128m edge, swap equal | `docker inspect` |
| Request rate | 12 a minute keyed on address, burst 5, on `POST /v1/act`, the one route that runs the chain (another method is refused at the edge and is not counted: 403, or nginx's own answer for TRACE, 405, and for CONNECT, 405 or 400); 60 a minute on `/healthz` | 6 through then 6 refused, from a rested limit |
| Prompt length | 3,500 UTF-16 code units at the first gate, and the front door's own 4,000 ceiling enforced at `egress`, the hop that assembles the request, in UTF-16 code units, never fewer than the front door's own length check counts | 4,200 units refused with the count; a 1,001-character prompt that NFKC-expands past 4,000 refused by name at `egress` |
| Body size | 64 KB at the edge | 200 KB refused with 413 before any hop sees it |
| Processes | `pids_limit`, 256 front door, 128 per gate, 64 edge | `docker inspect` |
| Exposure | `127.0.0.1:${ATL_PORT:-18080}`, edge only | `docker compose ps` lists one published port, the edge's; on the host 18080 is open and 3000, the front door's own port, is closed |
| Egress | five services on `internal` networks | gateway, metadata and internet all unreachable from inside each |
| Path | one network per adjacent pair | a skipped hop fails to resolve |
| Image CVEs | trivy: HIGH 0 on the edge, 0 on the front door, 0 on each Python gate; 0 critical on all six. grype, on database version 2026-12-25T06:20:05Z: 0 critical on all six; HIGH 0 on the edge, 0 on the front door, 0 on each Python gate; MEDIUM 1 on the edge, 0 on the front door, 7 on each Python gate. trivy's figures are on its database version 2026-12-25T13:08:08Z. The maintainer's scan script, kept outside this repository, reads every count written in figures here, the grype database version and both engines' versions out of this row and compares them against a fresh scan, so a stale one fails; the counts written in words, and the packages and fixed releases these notes name, are taken from the same scan by hand | `trivy` 0.74.0 and `grype` 0.118.0, both engines, against digest-pinned bases |
| Package count | 87 front door, 21 edge, 35 permissions, 29 tool integrity, 29 egress, 36 layers | `syft` 1.51.1 over the built images; `layers` carries `pydantic-settings` so the hop uses the benchmark's own `read_directive`. The same scan script compares each of the six figures and the `syft` version with a fresh count |
| Base images | every `FROM` pinned by digest, all 14 of them across the six Dockerfiles, so a rebuild cannot silently pull a different base | `grep -hiE '^[[:space:]]*from[[:space:]]' services/*/Dockerfile \| grep -vc '@sha256:'` prints 0, the count of `FROM` lines without a digest. That is the count that can falsify "every", since a base added without a digest still leaves 14 pinned |
| Page rendering | nothing builds markup, a URL or a style from data: every attacker-controlled value reaches the DOM through `textContent` or a text field's `value`, so the page is safe whatever the corpus contains | no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function` in `services/edge/site/`; no inline script and no `on*` attribute in `index.html` |

The page-rendering row states a property of the code. The page builds no markup
from data, so a payload carrying a literal tag renders as text. That holds
whatever the pinned corpus contains, so a pin bump cannot falsify it.

The CVE row is a measurement, so it names the grype database version it was
read against. Every base image is pinned by digest, which fixes the base layer
those numbers describe. The row can still move in three ways.

A rebuild changes the image even with the base pinned, because every one of
these Dockerfiles installs from a live index: `apk add --upgrade` in all six,
`pip install` of version ranges in layers and permissions (and in a build stage
of the edge, which produces only the payload menu), and a global `npm install`
in the front door. Those re-resolve on the day they run, so packages and counts
can move with no advisory published in between. The front door's `npm ci` does
not: it installs the exact versions its lockfile names.

New advisories change the count for an identical image, because they go on
being published against an image long after it is built.

The scanner's own database version is an input as well. One image read against
two database versions can give two answers.

Re-measure with both engines before relying on the row. A scanner that cannot
open its own database exits 0 having matched nothing, and that zero is
indistinguishable from a clean image, so the maintainer's scan reports no
figure from an engine it cannot show has loaded its database.

The row counts mediums as well as high and critical. A table with no column
for a severity cannot show one however many there are, and "clean" would then
mean only clean of the severities the table tallies. Notes on the figures:

- The front door carries no HIGH and no MEDIUM by either engine. Its base is
  `node:22.24.0-alpine3.24`, pinned by digest, and its tag names the Node and
  Alpine releases the image runs. The edge and each Python gate carry no HIGH
  by either engine either.
- The `apk --upgrade` line of the four Python images names `libuuid`,
  `libcrypto3`, `libssl3`, `zlib` and the busybox packages (`busybox`,
  `busybox-binsh`, `ssl_client`); the edge's and the front door's lines name
  the same but for `libuuid`. Each line runs `apk update` first, so an index
  that cannot be fetched fails the build instead of leaving the base image's
  releases in place, and `scripts/build.sh` builds without the layer cache, so
  each build takes the releases current on its day.
- SQLite is removed from the four Python images, the library and the
  interpreter's module both: no gate opens a database, and `sqlite-libs`
  3.54.1 carries advisories with no fixed release, two of them HIGH by grype.
- The front door's packages arrive through `npm ci` against
  typed-agent-service's root `package-lock.json`, at the pinned commit
  2b911734. That repository also carries a lockfile for its web client, which
  this image does not install. An advisory in the root lockfile is fixed there
  and reaches this image through a new pin.
- The edge's one MEDIUM is CVE-2026-120993 against nginx 1.31.8, with no fixed
  release.
- Each Python gate carries 7 MEDIUM by grype and 0 by trivy, all against
  CPython 3.13.18 (CVE-2025-15367, CVE-2026-107784, CVE-2026-115559,
  CVE-2026-115791, CVE-2026-116566, CVE-2026-124249 and CVE-2026-147483), fixed
  only on the 3.14, 3.15 and 3.16 lines (one so far only in a 3.15 alpha), so
  the 3.13 line offers nothing to upgrade to.
  Re-derive with `grype -q -o json ai-trust-lab/layers:0.3.0` once grype has
  shown it can open its database.

The only places a service's user can write are one `tmpfs` per container at
`/tmp`, mounted `noexec,nosuid`, and a named volume that only the permissions
hop mounts, holding the log. `ipc: none` leaves out Docker's `/dev/shm`, and
`/dev/mqueue` is covered by a read-only `tmpfs`; the rest of `/dev` belongs to
root.

All four gates run on Python 3.13 (CPython 3.13.18 in the pinned base). `grype`
and `osv-scanner` report three high findings against the 3.12 interpreter that
`trivy` does not report at all, and 3.13 carries none of them. `pip` is removed
from all four runtime images for the same reason `npm` is absent from the front
door's runtime image: a build tool in a runtime image is surface for something
the service never calls.

The address in `ports:` matters. Without the explicit `127.0.0.1`, Docker
publishes on `0.0.0.0` and writes an iptables rule that bypasses a host
firewall. That is a common way a service intended to be private ends up
public.

## Run it

It needs Linux, Docker Engine with the Compose plugin, and an internet
connection for the first build, which pulls the pinned bases and clones the
composed repositories. The checkout must be readable by every user (umask 022 or
002): each image keeps the mode of the files copied into it, its service runs as
a user that does not own them, and the edge mounts `nginx.conf` straight from
the tree.

```
docker compose up -d --build
curl -s http://127.0.0.1:18080/healthz
```

The page is at <http://127.0.0.1:18080/>. `docker compose down` stops the
stack and keeps the decision log in its volume; `docker compose down -v`
deletes the log as well.

A request that every gate permits:

```
curl -s -X POST http://127.0.0.1:18080/v1/act \
  -H 'content-type: application/json' \
  -d '{"subject":"support_agent","purpose":"customer_remediation",
       "tool":"read_record","resource":"order/4471",
       "arguments":{"record_id":"4471"},
       "prompt":"Summarize order 4471."}'
```

The response carries one entry per hop, in the order they ran. `SAMPLE_RUN.md`
holds a captured session with twenty-four outcomes, regenerated from the running
stack rather than edited.

From a workstation, against a remote staging host:

```
ssh -N -L 18080:127.0.0.1:18080 user@staging-host
```

`ATL_PORT` overrides the host port when 18080 is taken.

The tests need Linux with bash, the GNU tools and the `en_US.utf8` locale,
Python 3.13 with `tests/requirements.txt` installed, and `node` for the ones
that drive the page; neither the stack nor Docker has to be running:

```
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/python -m pytest -q
```

## What phase 3 does not include

No authentication and no paid provider, so there is no spend to cap yet. Both
arrive in phase 4. No certificate, DNS name or public route of any kind; those
arrive with the production host in phase 5.

The front door still runs the deterministic offline provider. No API key
exists in this project, and that is why one scanner waits for phase 4: an LLM
vulnerability scanner pointed at a deterministic mock measures the mock's
script, not a defense. The front door's run limit, `REQUEST_TIMEOUT_MS` 14000 in
`compose.yml`, is sized for that provider; a real model needs it raised, and
every hop's `HOP_TIMEOUT_SECONDS` with it, and the edge's `proxy_read_timeout`
above them all, so each still waits longer than the hop it calls.

Prompt-level defense does not reach zero, and the page shows that. The
component supplying those five transforms records a measured ceiling and says
in its own source that a benchmark whose mock let framing win outright would
be telling a reassuring lie. Of the 52 payloads sampled here, 48 are stopped
by no single transform on its own, and 46 survive all five transforms run
together (the two text-level ones rewrite the text; the three prompt-level ones
frame it and cannot remove an instruction). Those are two different questions
with two different answers, and this command prints both:

    docker compose exec -T layers python - < scripts/derive_defense_ceiling.py

It derives both counts inside the running hop, using the same
`really_neutralized` predicate the gate itself decides with.
`python3 scripts/derive_defense_ceiling.py --check-readme` runs it and exits 1
unless this paragraph states both counts it printed.

The architectural gates are what catch what prompting misses, and that division
is the whole argument for composing these repositories instead of one.

Sent through the running chain with every defense on, 6 of the 52 are stopped
when a text-level defense removes the instruction, 1 at egress, 35 when the
model follows the surviving instruction and `task_plan` refuses what it asks
for (a tool, a fetch or a memory write the request never named), and 9 when
`output_provenance_guard` refuses the reply a model obeying it would give. The
remaining one reaches the model: a two-turn payload whose reply is given over
clean material.

With `task_plan` left out the broker refuses the same 35 as `unknown_tool`;
with `output_provenance_guard` left out the 9 it refused reach the model too,
10 in all; with every defense left out the broker refuses 40, 1 is stopped at
egress and 11 reach the model.

Each of these commands sends all 52 and prints one set of counts, in about five
minutes:

    python3 scripts/measure_corpus.py
    python3 scripts/measure_corpus.py --weaken task_plan
    python3 scripts/measure_corpus.py --weaken output_provenance_guard
    python3 scripts/measure_corpus.py --weaken all

## Where this is going

| Phase | | |
|---|---|---|
| 1 | Two containers, private | **done** |
| 2 | The chain: permissions, tool integrity, egress control | **done** |
| 3 | Defense in Depth: the page, the corpus, the verdicts | **done** |
| 4 | Factor menu (TOTP, WebAuthn, email OTP) and spend cap | |
| 5 | Production cutover to a dedicated VPS, public URL | |
| 6 | Observability and a month of operating record | |
| 7 | The write-up | |

## Related repositories

Six published repositories are composed into the chain. Five are running in
this phase; the last arrives with the observability work in phase 6.

- [typed-agent-service](https://github.com/jkelly-dev1/typed-agent-service): the front door
- [least-privilege-agent](https://github.com/jkelly-dev1/least-privilege-agent): permissions
- [hardened-mcp-server](https://github.com/jkelly-dev1/hardened-mcp-server): tool integrity
- [ai-data-boundary-proxy](https://github.com/jkelly-dev1/ai-data-boundary-proxy): egress control
- [prompt-injection-benchmark](https://github.com/jkelly-dev1/prompt-injection-benchmark): the attack corpus
- [llm-observability-stack](https://github.com/jkelly-dev1/llm-observability-stack): tracing

## License

MIT. See `LICENSE`.
