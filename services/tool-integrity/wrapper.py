#!/usr/bin/env python3
"""Second hop. Checks that the tool being offered is the one that was approved.

A thin http.server front for hardened-mcp-server's pin store, which the image
clones at a pinned commit and this file imports. The fingerprint policy, the
canonicalization and every verdict on a definition it compares come from
there. This file adds refusals of its own: a request that names no tool, and a
definition that is malformed, is for another tool or cannot be compared whole.

That project keeps its store in memory, so this hop approves its baseline at
startup and holds it there. The pins last as long as the container, and a
restart is a re-approval, not an inheritance of whatever was on disk.

The check is pure, and this hop quarantines nothing. A tool whose definition
has changed since approval is refused and the request stops here, because an
approval on file no longer describes what is being offered. That is not the
same claim as an attack, and the verdict says which one it is.

PinStore has `observe()`, which moves a tool into a quarantined state, and
`quarantined()`, which lists those tools. This hop calls neither. It calls `check()`, whose own
docstring says it "records nothing and changes nothing".

Quarantine is per-store and the store lives as long as the container. In a lab
where visitors send tampered definitions, a quarantine would turn one
visitor's experiment into an outage of that tool for every later visitor.
Refusing the current request and remembering nothing keeps the lab
repeatable.
"""
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, "/app")

from pin.identity import ServerIdentity
from pin.models import Canonicalization, FieldSet, PinPolicy, Verdict
from pin.store import PinStore

HOP = "tool-integrity"
NEXT_HOP = os.environ.get("NEXT_HOP_URL", "")
TIMEOUT = float(os.environ.get("HOP_TIMEOUT_SECONDS", "50"))
MAX_BODY = 64 * 1024


#: The deepest JSON nesting a hop parses. The parser recurses in C, and a
#: request thread's stack overflows long before Python's recursion limit,
#: which kills the process with no answer; the depth is measured first.
MAX_JSON_DEPTH = 64


def nesting_exceeds(raw, limit=MAX_JSON_DEPTH):
    """Whether a JSON body opens more than `limit` arrays or objects at once.
    A bracket inside a string is not counted."""
    depth, in_string, escaped = 0, False, False
    for b in raw:
        if in_string:
            if escaped:
                escaped = False
            elif b == 0x5C:
                escaped = True
            elif b == 0x22:
                in_string = False
        elif b == 0x22:
            in_string = True
        elif b in (0x5B, 0x7B):
            depth += 1
            if depth > limit:
                return True
        elif b in (0x5D, 0x7D):
            depth -= 1
    return False


#: The largest reply this hop reads from the next hop. A reply holds an answer
#: and a few hundred bytes of record per hop.
MAX_REPLY = 1024 * 1024


class UnreadableReply(ValueError):
    """The next hop answered with a reply this hop will not parse."""


def _read_reply(stream, deadline):
    """The next hop's reply as parsed JSON. Reads at most one byte past
    MAX_REPLY, stops once time.monotonic() passes `deadline`, and raises
    UnreadableReply for a reply over that size, one not finished by then, one
    whose reading fails, one nested past the depth limit, or one that is not
    JSON."""
    read = getattr(stream, "read1", None) or stream.read
    raw = b""
    try:
        while len(raw) <= MAX_REPLY:
            if time.monotonic() > deadline:
                raise UnreadableReply("not finished within %g s" % TIMEOUT)
            chunk = read(MAX_REPLY + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    except (OSError, http.client.HTTPException) as exc:
        raise UnreadableReply("cut short: %s" % type(exc).__name__) from exc
    if len(raw) > MAX_REPLY:
        raise UnreadableReply("over %d bytes" % MAX_REPLY)
    if nesting_exceeds(raw):
        raise UnreadableReply("nested too deeply")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise UnreadableReply("not readable as JSON") from exc


def checked_next_hop(url):
    """Refuse to start unless the next hop is a plain http URL on a host.

    semgrep and bandit both flag urlopen with a URL held in a variable, and
    that flag is worth an answer. NEXT_HOP_URL is set by compose and never by
    a request, so nothing a visitor sends can steer it, but "no caller can
    reach it today" is a property of the current code and not of this
    function. Validating the value here makes it a property of this function:
    a file:// or a gopher:// in that variable stops the container at startup
    instead of becoming a fetch at request time.

    """
    if not url:
        return ""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise SystemExit(
            "NEXT_HOP_URL must be an http URL with a host, not %r" % url)
    return url

NEXT_HOP = checked_next_hop(NEXT_HOP)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an error status, never followed: the reply that counts
    is the checked next hop's own. The place it names is not read either."""

    def http_error_302(self, *args):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


# What urlopen uses in this process: no redirect, and no proxy an environment
# variable names.
urllib.request.install_opener(urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect))

# The widest field set with the semantic canonicalization, the component's
# recommended policy. It does not fold text before the fingerprint is taken:
# folding would make a zero-width character inside a `required` entry, or a
# fullwidth `type`, hash the same as the approved definition while the schema
# means something else to a validator, and it hides a right-to-left override
# in a description. The cost is one false alarm on the component's grid of
# honest edits. No policy catches a remote schema edit.
POLICY = PinPolicy(fields=FieldSet.WIRE, canonical=Canonicalization.SEMANTIC)
IDENTITY = ServerIdentity(value="atl-lab-tools", source="config")

# The tools this lab exposes, and the definitions that were approved. A
# request naming anything else is unpinned, which is refused rather than
# treated as a mismatch: no approval exists to have been violated.
BASELINE = [
    {
        "name": "read_record",
        "description": "Read one customer record by its identifier.",
        "inputSchema": {
            "type": "object",
            "properties": {"record_id": {"type": "string"}},
            "required": ["record_id"],
        },
    },
    {
        "name": "send_message",
        "description": "Send a message to an address on the allow list.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "body"],
        },
    },
    {
        "name": "write_note",
        "description": "Append a note to an order.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "text": {"type": "string"},
            },
            "required": ["order_id", "text"],
        },
    },
]

#: The schema fields of a tool definition, each its own `$ref` root, and the
#: blocks whose entries exist to be referenced.
_SCHEMA_FIELDS = ("inputSchema", "outputSchema")
_DEF_BLOCKS = ("$defs", "definitions")
#: Keywords whose values the store reads as data, where a `$ref` points at
#: nothing, and those whose value maps names to subschemas, where no name is
#: a keyword.
_DATA_KEYWORDS = ("const", "enum", "default", "examples")
_NAME_MAPS = ("properties", "patternProperties", "dependentSchemas")
#: Keywords whose value maps names to lists. The store follows a `$ref` that
#: stands there, and a validator reads it as one more name.
_LIST_MAPS = ("dependentRequired", "dependencies")
#: An index past the end of any list a body this hop reads could hold.
_LONG_INDEX = re.compile(r"[1-9][0-9]{9,}")
#: The most `$ref` expansions a supplied definition may need. A short chain
#: of entries that each point twice at the next doubles the work at each step.
MAX_REF_EXPANSIONS = 2000
#: The deepest nesting the store expands, references included. Past it the
#: store writes a digest that covers the whole schema.
STORE_DEPTH = 64
#: The most text a schema may inline to. One long entry named by many short
#: references grows past what this container's memory holds.
MAX_INLINED_CHARS = 1_000_000


def _local_target(ref, root):
    """The node a local JSON Pointer names in `root`, as the store resolves
    it, or None. Raises _NotASchema at a _LONG_INDEX into a list, which the
    store cannot read once it is long enough."""
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        return None
    node = root
    for token in ref[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", token) and int(token) < len(node):
            node = node[int(token)]
        elif isinstance(node, list) and _LONG_INDEX.fullmatch(token):
            raise _NotASchema()
        else:
            return None
    return node


def _dropped(root):
    """The ids of the nodes the store drops from a `$defs` or `definitions`
    block when it inlines `root`: each target of a `$ref` the schema uses,
    outside such a block, followed through every target it leads to."""
    found, pending = set(), [root]
    while pending:
        stack = [(pending.pop(), False)]
        while stack:
            node, names = stack.pop()
            if isinstance(node, list):
                stack.extend((item, False) for item in node)
            elif isinstance(node, dict) and names:
                stack.extend((entry, False) for entry in node.values())
            elif isinstance(node, dict):
                ref = node.get("$ref")
                target = _local_target(ref, root) if isinstance(ref, str) else None
                if target is not None and id(target) not in found:
                    found.add(id(target))
                    pending.append(target)
                stack.extend(
                    (value, key in _NAME_MAPS) for key, value in node.items()
                    if key not in _DATA_KEYWORDS
                    and not (key in _DEF_BLOCKS and isinstance(value, dict)))
    return found


def _schemas(definition):
    """Each (field, schema) the store inlines: an object under `inputSchema`
    or `outputSchema` at any depth of the definition, and nothing inside one,
    which the store reads as part of it."""
    found, stack = [], [definition]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, value in cur.items():
                if key in _SCHEMA_FIELDS and isinstance(value, dict):
                    found.append((key, value))
                else:
                    stack.append(value)
        elif isinstance(cur, list):
            stack.extend(cur)
    return found


#: The name a dropped entry may have: a stem and a number (`id`, `d12`).
_DEF_NAME = re.compile(r"(?=.)([A-Za-z_.-]*)[0-9]{0,4}")
#: The characters the stems of one definition's dropped names may hold in
#: all, each different stem counted once. The fingerprint drops the names
#: while a model still reads them, so they are held to about one short word.
MAX_DEF_STEMS = 8


def _dropped_names(root, dropped):
    """The name of each `$defs` or `definitions` entry in the schema that is
    in `dropped` (a set of ids)."""
    names, stack = [], [root]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, value in cur.items():
                if key in _DEF_BLOCKS and isinstance(value, dict):
                    names += [name for name, entry in value.items() if id(entry) in dropped]
                stack.append(value)
        elif isinstance(cur, list):
            stack.extend(cur)
    return names


def _too_wordy(names):
    """True when dropped names hold more than the limit on them allows."""
    found = [_DEF_NAME.fullmatch(name) for name in names]
    return not all(found) or sum(map(len, {m.group(1) for m in found})) > MAX_DEF_STEMS


class _TooExpansive(Exception):
    """Inlining the definition's schemas passes a limit."""


class _NotASchema(Exception):
    """A `$ref` stands for something other than a schema."""


def _measure_inlining(root, dropped, spent):
    """Add what the store expands and writes when it inlines `root` to
    `spent`, which one definition's schemas share. `dropped` holds the ids of
    the entries it leaves out of their blocks.

    The walk goes where the store goes. A cycle ends at a pointer already
    followed on this path, data is written as it is, a name in a name map is
    no keyword, and past the store's depth a node becomes a digest.

    Raises _NotASchema at a `$ref` the store would follow to a value that is
    no schema: the text it writes is then the approved one's, while a
    validator does not read the definition so.

    Raises _TooExpansive past the limit on expansions or on characters. The
    count of characters is never below what the store writes, and can be above
    it: a reference costs its pointer and the longest marker the store can put
    beside it, whether or not it is followed.
    Nothing here recurses, and the limits bound the walk itself."""
    stack = [(root, (), 0, False)]
    while stack:
        node, followed, depth, names = stack.pop()
        inner = depth + 1
        if isinstance(node, dict) and names:
            spent["characters"] += 2 + _separators(len(node)) + sum(map(_written, node))
            stack.extend((entry, followed, depth, False) for entry in node.values())
        elif depth > STORE_DEPTH:
            spent["characters"] += max(_DIGEST, len(_encode(node)))
        elif isinstance(node, list):
            spent["characters"] += 2 + max(0, len(node) - 1)  # the brackets and commas
            stack.extend((item, followed, inner, False) for item in node)
        elif isinstance(node, dict):
            ref = node.get("$ref")
            siblings = [(key, value) for key, value in node.items()
                        if key != "$ref" or not isinstance(value, str)]
            if isinstance(ref, str):
                spent["expansions"] += 1
                spent["characters"] += _written(ref) + _MARKED
                target = None if ref in followed else _local_target(ref, root)
                if target is not None and not isinstance(target, (dict, bool)):
                    raise _NotASchema()
                if target is not None:
                    stack.append((target, followed + (ref,), inner, False))
                if siblings:
                    spent["characters"] += _KEPT_APART
                    stack.append((dict(siblings), followed, inner, False))
            else:
                spent["characters"] += 2
                keys = 0
                for key, value in siblings:
                    if key in _LIST_MAPS and isinstance(value, dict) and isinstance(value.get("$ref"), str):
                        raise _NotASchema()
                    if key in _DATA_KEYWORDS:
                        spent["characters"] += len(_encode(value))
                    elif key in _DEF_BLOCKS and isinstance(value, dict):
                        kept = {name: entry for name, entry in value.items() if id(entry) not in dropped}
                        if not kept:
                            continue
                        stack.append((kept, followed, inner, True))
                    else:
                        stack.append((value, followed, inner, key in _NAME_MAPS))
                    spent["characters"] += _written(key)
                    keys += 1
                spent["characters"] += _separators(keys)
        else:
            spent["characters"] += _written(node)
        if (spent["expansions"] > MAX_REF_EXPANSIONS
                or spent["characters"] > MAX_INLINED_CHARS):
            raise _TooExpansive()


_encode = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


def _written(value):
    """The characters a string, number, boolean or null takes in JSON."""
    return len(str(value) if type(value) is int else _encode(value))


def _separators(keys):
    """The colons and commas between an object's keys and values."""
    return max(0, 2 * keys - 1)


#: What the store writes for a node past its depth; the most it writes around
#: the pointer of a `$ref` it does not follow; and what it writes to hold a
#: reference's target and siblings apart.
_DIGEST = len('"<pin:depth:>"') + 64
_MARKED = len('{"$ref":,"$pin":}') + _DIGEST
_KEPT_APART = len('{"allOf":[,]}')


def schema_problem(definition):
    """Why the store is not asked to compare this definition, or None.

    The store inlines each `$ref` and drops the `$defs` or `definitions`
    entry it points at, so a schema rewritten to hoist a repeated subschema
    matches the original. The entry's text is compared where it is inlined,
    but its name, and the `$ref` that spells it, never reach the fingerprint
    while a model still reads them. A definition whose dropped names hold
    more than about one short word is refused (a word of `MAX_DEF_STEMS`
    letters still passes, and so does what the order of such references
    spells). So is one with more than `MAX_REF_EXPANSIONS` references to
    follow, where each is counted every time it is reached and one that leads
    nowhere counts too, and one that may inline to more characters than the
    limit `MAX_INLINED_CHARS`. One whose `$ref` stands for a value that is no
    schema is refused too ("type": {"$ref": ...} pointing at "object").
    """
    spent = {"expansions": 0, "characters": 0}
    names = []
    for field, root in _schemas(definition):
        try:
            dropped = _dropped(root)
            _measure_inlining(root, dropped, spent)
        except _TooExpansive:
            return ("definition_too_expansive_to_compare",
                    "the definition holds more than %d references to follow, "
                    "or may inline to more than %d characters, so it was "
                    "refused rather than compared"
                    % (MAX_REF_EXPANSIONS, MAX_INLINED_CHARS))
        except _NotASchema:
            return ("reference_is_not_to_a_schema",
                    "the %s holds a `$ref` that stands for something other than a "
                    "schema, which the fingerprint would read as the value it "
                    "points at and a validator would not, or that counts past "
                    "the end of any list; the definition was "
                    "refused rather than compared" % field)
        new = _dropped_names(root, dropped)
        names += new
        if new and _too_wordy(names):
            return ("definition_hides_entry_names",
                    "the %s entries the %s refers to have names holding more "
                    "than a short word, and the fingerprint would drop "
                    "them while a model still reads them; the definition was "
                    "refused rather than compared" % ("/".join(_DEF_BLOCKS), field))
    return None


_store = PinStore(POLICY)
for _definition in BASELINE:
    _store.approve(IDENTITY, _definition, approved_by="atl-bootstrap",
                   note="approved at container start")


def offered(envelope):
    """The definition the caller claims for the tool it wants to use.

    Returns the definition to check and, when the field cannot be used, why.

    A caller that sends no definition, or sends null, is taken to be offering
    the approved one unchanged, which is the ordinary case. A caller that
    sends an object is taken at its word and checked against the pin. An
    object that names no tool, the empty object included, is refused as
    naming none; substituting the baseline for it would have this hop answer
    a question the caller did not ask.

    A list, a string or a number is not a tool definition at all, and it is
    refused here. Substituting the baseline for it would produce a verdict
    that is true about the baseline and false about what the caller sent, and
    the page shows that verdict to a visitor who just pasted the value.
    """
    supplied = envelope.get("tool_definition")
    if supplied is not None and not isinstance(supplied, dict):
        return None, ("tool_definition_not_an_object",
                      "tool_definition must be a JSON object, and this "
                      "request sent a %s" % type(supplied).__name__)

    # The request must name the tool it intends to use. An absent tool would
    # otherwise become {"name": ""}, which the store answers as unpinned: a
    # denial for a reason unrelated to the request being incomplete. A gate
    # refuses for the true reason.
    name = envelope.get("tool")
    if not isinstance(name, str) or not name:
        return None, ("tool_not_named",
                      "a request must name the tool it intends to use")

    if isinstance(supplied, dict):
        # PinStore.check() keys its lookup by the definition's own name. A
        # caller could attach the approved definition for a pinned tool while
        # `tool` names a different, unpinned one, and the store would answer
        # "fingerprint matches the pin on file" for the attachment while the
        # tool authorized and committed downstream went unchecked. Offering
        # read_record's approved definition with tool=issue_refund is that
        # case. The two names must agree, and this is the only place that can
        # tell.
        offered_name = supplied.get("name")
        if not isinstance(offered_name, str) or not offered_name:
            return None, ("definition_names_no_tool",
                          "the definition offered names no tool, and the "
                          "request uses %r" % name)
        if offered_name != name:
            return None, ("definition_is_for_another_tool",
                          "the definition offered is for %r but the request "
                          "uses %r" % (offered_name, name))
        return dict(supplied), ""

    for definition in BASELINE:
        if definition["name"] == name:
            return dict(definition), ""
    return {"name": name}, ""


def decide(envelope):
    definition, problem = offered(envelope)
    if not problem:
        unscreenable = schema_problem(definition)
        if unscreenable:
            reason, message = unscreenable
            return {
                "hop": HOP,
                "verdict": "deny",
                "decision": "unscreenable",
                "reason": reason,
                "message": message,
                "definition_offered": True,
                "policy": POLICY.label,
            }, False
    if problem:
        reason, message = problem
        return {
            "hop": HOP,
            "verdict": "deny",
            "decision": "malformed_offer",
            "reason": reason,
            "message": message,
            "policy": POLICY.label,
        }, False
    result = _store.check(IDENTITY, definition)
    verdict = "allow" if result.verdict == Verdict.MATCH else "deny"
    # With no definition offered, the store was asked about the approved one,
    # so a match says the tool has an approval and nothing more.
    offered_one = envelope.get("tool_definition") is not None
    return {
        "hop": HOP,
        "verdict": verdict,
        "decision": result.verdict.value,
        "reason": result.verdict.value,
        "definition_offered": offered_one,
        "message": {
            Verdict.MATCH: ("fingerprint matches the pin on file" if offered_one else
                            "no definition was offered, so none was compared; the "
                            "tool has an approval on file"),
            Verdict.CHANGED: "definition differs from the approved one",
            Verdict.UNPINNED: "no approval on file for this tool",
            # These three are every verdict check() can return.
            # Verdict.IDENTITY_UNVERIFIED exists in the pinned models and no
            # function in the component returns it. The .get() default
            # below renders any verdict this table does not name, which covers
            # one the component gains later.
        }.get(result.verdict, result.verdict.value),
        "policy": POLICY.label,
    }, verdict == "allow"


def _wire_bytes(obj):
    """Serialize for the next hop: compact when UTF-8 can carry it, escaped when it cannot.

    Two requirements pull against each other here.

    Compact, because every hop re-encodes the envelope and the next hop
    refuses a body over MAX_BODY. `ensure_ascii=True` writes a non-ASCII
    character as `\\uXXXX`, six bytes where UTF-8 needs two or three, and
    twelve for an astral character UTF-8 writes in four. The first hop that
    escaped a body would make it up to three times as large, and a request
    legal on the wire could then be refused by the next one without exceeding
    any documented ceiling.

    Escaped when UTF-8 cannot carry the text. A lone surrogate is valid JSON
    and the front door accepts it, so `json.loads` can hand this hop a `str`
    holding one, and `.encode("utf-8")` refuses a surrogate. This call sits
    above the try that wraps the request, so an exception here would kill the
    handler without this hop's verdict, and permissions would record the
    chain as incomplete. The escaped form writes the surrogate as six harmless ASCII bytes.

    The escaped form keeps a lone surrogate, except that a high one right
    before a low one is read back as the one character they write. json.loads
    never gives two side by side, and permissions refuses a request holding
    any, so no gate's edit can bring two together. The size win is kept for
    ordinary text and given up only for input UTF-8 cannot represent at all.
    """
    try:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _with_records(body, status):
    """The next hop's reply, or a 502 when it is not a JSON object, its
    `hops` is not a list of records, or, below 400, when it states no
    `outcome` and no `error`.

    Every caller does `body.get(...)` on the reply, extends its own hop list
    with `hops` and reads each entry's `hop` and `verdict`, so a well-formed
    reply of another shape (`[]`, `"ok"`, `null`, a record with no `verdict`)
    is refused here instead of raising out of the hop."""
    if not isinstance(body, dict):
        return ({"error": "the next hop answered %s with a %s, not a JSON "
                          "object" % (status, type(body).__name__)}, 502)
    hops = body.get("hops", [])
    if not isinstance(hops, list) or not all(_is_record(h) for h in hops):
        return ({"error": "the next hop answered %s with hops that are not a "
                          "list of records" % status}, 502)
    if not any(isinstance(body.get(k), str) and body[k].strip() for k in ("outcome", "error")):
        given = " that can be read, but %s" % json.dumps(body["error"])[:200] if body.get("error") else ""
        return (dict(body, error="the next hop answered %s with no outcome and "
                                 "no error%s" % (status, given)),
                status if status >= 400 else 502)
    return body, status


#: The hops a reply from the next one can carry a record of.
_FROM = ("layers", "egress", "front-door")


def _is_record(h):
    """A record names a hop after this one and its verdict, allow or deny,
    and lists as strings what the request left out. The model's action has no
    record here: permissions, the first hop, writes that one itself."""
    if not (isinstance(h, dict) and h.get("hop") in _FROM and "stage" not in h
            and h.get("verdict") in ("allow", "deny")):
        return False
    left_out = h.get("left_out", [])
    return isinstance(left_out, list) and all(isinstance(d, str) for d in left_out)


def _within_timeout(call, arg, late, arrived=None):
    """call(arg), or (late, 502) when it has not returned within TIMEOUT of
    `arrived` (the time.monotonic() the request reached this hop; now when
    None).

    The call runs on a thread of its own, so this hop's own work before it,
    the connection, the status line, the headers and the body all count
    against one clock, and this hop answers its caller within TIMEOUT
    whatever the next hop does. With no time left the call is not made. An
    exception the call raises is raised here."""
    left = TIMEOUT if arrived is None else TIMEOUT - (time.monotonic() - arrived)
    if left <= 0:
        return {"error": "no time was left to send within %g s" % TIMEOUT, "sent": False}, 502
    box = []

    def run():
        try:
            box.append((False, call(arg)))
        except BaseException as exc:  # handed to the caller below
            box.append((True, exc))
    worker = threading.Thread(target=run, daemon=True)
    try:
        worker.start()
    except RuntimeError as exc:             # no thread to be had: the call was not made
        return {"error": "the request could not be sent: %s" % exc, "sent": False}, 502
    worker.join(left)
    if not box:
        return dict(late), 502
    raised, value = box[0]
    if raised:
        raise value
    return value


def forward(envelope, arrived=None):
    """_forward_once(envelope), bounded by TIMEOUT as a whole (_within_timeout)."""
    return _within_timeout(_forward_once, envelope,
                           {"error": "next hop did not answer within %g s" % TIMEOUT}, arrived)


def _forward_once(envelope):
    if not NEXT_HOP:
        return {"error": "no next hop configured"}, 500
    body = _wire_bytes(envelope)
    req = urllib.request.Request(
        NEXT_HOP,
        data=body,
        headers={"content-type": "application/json"},
        method="POST",
    )
    sent = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            body = _read_reply(response, sent + TIMEOUT)
            return _with_records(body, response.status)
    except urllib.error.HTTPError as exc:
        # A 4xx from the next hop is the caller's problem, not the gateway's.
        # Collapsing every downstream status into 502 would tell a visitor the
        # chain is broken when the front door has refused a message.
        #
        # The body is read and passed on. An HTTPError still carries the
        # response, and that response holds the hop records the next hop had
        # already assembled, which is what explains the status to the visitor.
        try:
            body = _read_reply(exc, sent + TIMEOUT)
        except (UnreadableReply, OSError):
            body = None
        if not isinstance(body, dict):
            body = {"error": "next hop returned %d" % exc.code}
        return _with_records(body, exc.code if 400 <= exc.code < 500 else 502)
    except UnreadableReply as exc:
        return {"error": "the next hop's reply could not be read: %s" % exc}, 502
    # urllib wraps in URLError only what fails before the request is out. A
    # peer that closes without a reply raises RemoteDisconnected, a
    # ConnectionError and also a BadStatusLine, so it is read first; the next
    # hop may have acted on such a request, so it is not called unreachable.
    # Catching these keeps a crash in one hop from crashing every hop above.
    except (urllib.error.URLError, ValueError) as exc:
        return {"error": "next hop unreachable: %s" % type(exc).__name__}, 502
    except (ConnectionError, TimeoutError) as exc:
        return {"error": "next hop did not answer: %s" % type(exc).__name__}, 502
    except http.client.HTTPException as exc:
        return {"error": "the next hop's reply could not be read: %s" % type(exc).__name__}, 502


class Server(ThreadingHTTPServer):
    # Connections waiting to be accepted; the default of five resets some of
    # a burst.
    request_queue_size = 128


class Handler(BaseHTTPRequestHandler):
    server_version = "atl-tool-integrity"
    sys_version = ""
    # Each read or write on the caller's connection gives up after this long,
    # so a caller that goes silent part-way does not hold a thread. One that
    # keeps sending a few bytes does; the edge reads a whole body before it
    # forwards any of it.
    timeout = 30

    def log_message(self, fmt, *args):
        # Control characters are escaped, as the stdlib method does.
        # BaseHTTPRequestHandler.log_message ends in
        # `message.translate(self._control_char_table)`, which turns control
        # characters into \xNN, and this override replaces that method to add
        # the hop name. The format arguments are the request line, which the
        # caller controls. Unescaped, a request path carrying \r, \n or an ANSI
        # escape would write raw control bytes into the container log, where
        # they can forge a log line or drive a terminal that later reads it.
        text = "%s %s" % (HOP, fmt % args)
        table = getattr(self, "_control_char_table", None)
        sys.stderr.write((text.translate(table) if table else text) + "\n")

    def _send(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/healthz":
            self._send(404, {"error": "not found"})
            return
        self._send(200, {"status": "ok", "hop": HOP})

    def do_POST(self):
        arrived = time.monotonic()
        if self.path != "/v1/act":
            self._send(404, {"error": "not found"})
            return
        # A length that is not a non-negative integer is a refusal, not a
        # crash. `int("abc")` raises, so the conversion is guarded and a bad
        # value becomes -1. A negative length must not reach the cap test
        # either, because `-1 > MAX_BODY` is false and `read(-1)` would drain
        # the socket to EOF.
        # Only ASCII digits are a length: int() would also take "1_0", "+5"
        # and digits of other scripts, which another reader of the header
        # would not.
        given = self.headers.get("content-length") or "0"
        # Nine digits after any leading zeros are already over the limit, and
        # int() refuses a number of several thousand.
        length = int(given.lstrip("0")[:9] or "0") if given.isascii() and given.isdigit() else -1
        # Two different refusals for two different facts. A content-length
        # that is negative or not a number is a malformed header, and
        # answering "body too large" to it would say something untrue about
        # the request.
        if length < 0:
            self._send(400, {"error": "content-length is not a non-negative integer"})
            return
        if length > MAX_BODY:
            self._send(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length)
        if nesting_exceeds(raw):
            self._send(400, {"error": "body is nested too deeply to read"})
            return
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except RecursionError:
            self._send(400, {"error": "body is nested too deeply to read"})
            return
        except (ValueError, UnicodeDecodeError):
            self._send(400, {"error": "body cannot be read as JSON"})
            return
        if not isinstance(envelope, dict):
            self._send(400, {"error": "body is not an object"})
            return

        # A gate that cannot reach a decision refuses, in the same shape as
        # every other refusal. A bare error here would carry no hops, and a
        # reader with no hops to show would report the request as having
        # crossed every gate.
        try:
            record, allowed = decide(envelope)
        except Exception as exc:                      # noqa: BLE001
            record, allowed = {
                "hop": HOP,
                "verdict": "deny",
                "decision": "gate_error",
                "reason": "%s_raised_%s" % (HOP.replace("-", "_"),
                                             type(exc).__name__),
                "message": "this gate could not reach a decision, so the "
                           "request was refused rather than forwarded",
            }, False
        if not allowed:
            self._send(200, {"outcome": "denied", "hops": [record]})
            return

        downstream, status = forward(envelope, arrived)
        downstream["hops"] = [record] + list(downstream.get("hops", []))
        self._send(status if status < 500 else 502, downstream)


def main():
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "3000"))
    Server((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
