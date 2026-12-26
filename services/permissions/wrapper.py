#!/usr/bin/env python3
"""First hop of the chain. Decides whether the request is permitted at all.

This is a thin http.server front for least-privilege-agent's broker. The
broker is not modified and not copied: the image clones it at a pinned commit
and this file imports it. Whether a subject may use a tool for a purpose is
decided there. This file adds the lab's own refusals: a request it cannot
read, screen or record, and a model's turn the lab's rules do not allow.

The hop owns the decision log, and that is what puts it first. The broker
writes a hash-chained record for its own verdict, and this file appends a
second record once the rest of the chain has answered, so one file holds both
what was permitted and what actually happened downstream. A reader who trusts
neither can recompute the chain with the broker's own verifier.

A denial here does not forward. The next hop never sees a request the broker
refused, which is the difference between a gate and a logger.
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
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, "/app")

from broker.audit import AuditLog
from broker.broker import Broker
from broker.egress import EgressPolicy
from broker.handles import HandleVault
from broker.models import DecisionRecord, Provenance, Request
from broker.policy import Policy
from broker.tools import RecordStore, Transport

HOP = "permissions"
# The gates after this one, in chain order. compose.yml wires the same order
# through NEXT_HOP_URL, and a test compares the two.
LATER_GATES = ("tool-integrity", "layers", "egress")
# The prompt limit belongs at the first gate, not at the last one: a body that
# will be refused four hops down should not be carried four hops first.
#
# This cap is cheap and early, and it is not the ceiling. The ceiling belongs
# to the front door, which validates `message` with zod at
# `z.string().min(1).max(4000)` (typed-agent-service, src/routes/chat.ts:11,
# at the pinned commit). Two things keep this number from guaranteeing that
# ceiling on its own:
#   - Python's len() counts code points, and zod's .max() counts UTF-16 code
#     units (JS String.length) or code points, by zod version. utf16_len()
#     below counts code units, which are never fewer than code points, so an
#     astral character counts at least as much here as at the front door.
#   - the defenses in `layers` lengthen the text after this gate has passed
#     it. NFKC expands single characters into several and base64 runs are
#     replaced by their decoded plaintext, and no cap here can bound what that
#     produces.
# The front door's ceiling is enforced where the request is built, in
# egress/wrapper.py (MESSAGE_MAX), after the defenses have run. This cap is an
# early refusal of obviously oversized input, measured in the units the front
# door uses.
MAX_PROMPT = int(os.environ.get("MAX_PROMPT_CHARS", "3500"))
#: The longest subject, purpose, tool or resource accepted. No grant names
#: anything near it, and each is written into the decision log.
MAX_FIELD = 256
_IDENTITY_FIELDS = ("subject", "purpose", "tool", "resource")
ROOT = Path("/app")
LOG_PATH = Path(os.environ.get("ATL_DECISION_LOG", "/var/lib/atl/decisions.jsonl"))
NEXT_HOP = os.environ.get("NEXT_HOP_URL", "")
TIMEOUT = float(os.environ.get("HOP_TIMEOUT_SECONDS", "60"))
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


def utf16_len(text):
    """Length in UTF-16 code units, never fewer than the front door counts.

    Python len() counts code points. zod's .max() at the front door counts
    UTF-16 units or code points, by zod version, and every character outside
    the BMP is two units and one code point. Measuring in code units keeps this
    cap at least as strict as the front door's limit in either case.
    """
    # `surrogatepass` because a lone surrogate is valid JSON and the front door
    # accepts it. "\ud800" is six ASCII bytes on the wire and a one-code-point
    # Python string that zod counts as one unit, and a plain
    # encode("utf-16-le") raises UnicodeEncodeError on it. This call sits
    # outside the guard, so that error would end the handler before it writes
    # the chain record or answers: a gate crashing on input the service it
    # protects accepts.
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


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


class CommitFailed(Exception):
    """An effect raised part-way through commit(), after earlier ones ran.

    Carries `performed`, the effects that ran before the failure, so the hop
    can record them. Without the names the caller knows only that something
    went wrong, and the log would have to omit effects that took place.
    """

    def __init__(self, performed, failed, cause):
        super().__init__("%s raised %s after %d effect(s) had been performed"
                         % (failed, type(cause).__name__, len(performed)))
        self.performed = list(performed)
        self.failed = failed
        self.cause = cause


class DeferredTransport(Transport):
    """A transport that records an effect instead of performing it.

    The broker both decides and executes. `Broker.handle()` ends in
    `return self._execute(...)`, and `_execute` calls
    `Transport.send_message` / `issue_refund` / `write_note` with the caller's
    arguments. That happens here, at the first gate, while the gate that reads
    the outbound text for identifiers is the last one. Performed in place, a
    tool effect would precede the data-boundary check that governs it.

    The broker is neither modified nor reimplemented. `handle()` is its only
    public entry point and it always executes, and rewriting its sequencing in
    this file would leave two copies of it to keep in step. The broker decides
    and sequences as it does upstream, and the effect is what gets deferred. Every call is captured here, none is
    performed, and `commit()` performs them only once the whole chain, egress
    included, has allowed the request.

    The upstream Transport is itself an in-memory recorder in this phase, so
    nothing leaves the container either way. Its own docstring says "a real
    deployment swaps in SMTP, an API, a bus", and this class is what makes
    that swap safe at this hop. Its value is the ordering being right before
    someone installs a transport that leaves.
    """

    def __init__(self):
        super().__init__()
        self.pending = []

    def send_message(self, to, body):
        self.pending.append(("send_message", (to, body)))
        return {"delivered_to": to, "characters": len(body), "deferred": True}

    def issue_refund(self, order_id, amount, currency):
        self.pending.append(("issue_refund", (order_id, amount, currency)))
        return {"refunded": amount, "currency": currency,
                "order_id": order_id, "deferred": True}

    def write_note(self, order_id, text):
        self.pending.append(("write_note", (order_id, text)))
        return {"order_id": order_id, "deferred": True}

    def take(self):
        """Hand over what is pending and forget it. Never returns it twice."""
        held, self.pending = self.pending, []
        return held

    def commit(self, held):
        """Perform the effects the chain has now cleared.

        Returns the names actually performed, and on a failure raises a
        CommitFailed carrying that list. Returning the intended names and
        letting the exception escape would let a transport that raises on the
        second of two effects leave the first one performed with no audit
        record of it. An effect that happened and was not recorded is the
        worst outcome this hop can produce.

        The upstream Transport is an in-memory recorder, so nothing here can
        raise in this phase. The class docstring places the value of deferral
        in the ordering being right before a transport that leaves is
        installed, and a commit that cannot report a partial failure is not
        ready for that transport.
        """
        done = []
        for name, args in held:
            try:
                getattr(super(), name)(*args)
            except Exception as exc:                          # noqa: BLE001
                raise CommitFailed(done, name, exc) from exc
            done.append(name)
        return done


def refuse_an_unappendable_log(path):
    """Refuse to start on a decision log this process could never append to.

    This reads the whole file, while the component reads only the tail.
    `AuditLog.last_hash()` seeks to `size - _TAIL_BYTES` (64 KiB) and its
    docstring says "read from the tail of the file only", so a bad line older
    than that window does not stop an append. Scanning the whole file
    therefore refuses to start on some logs this process could append to.
    That is the stricter direction, and it suits a tamper-evident log: a
    record that will not parse is a hole in the chain whether or not today's
    append reaches it. A gate may be stricter than the thing it protects, and
    it must never be looser.

    The pinned component raises `AuditLogCorrupt`, naming the file and the
    line, when the tail of the log is not a record. That turns an unappendable
    log into a failed request. This gate turns it into a refusal to start, the
    more useful failure: a hop that cannot append will fail every request it
    is given, and one message at boot naming the file and the line is worth
    more than a gate_error per caller.

    The bad line is reachable without an attacker. A record is one `os.write`
    on an `O_APPEND` descriptor followed by an fsync, so a container killed
    mid-write leaves at most one cut-off line at the end of the volume. That
    is rare, and not impossible.

    The log is not repaired here. Skipping a bad line would let the chain keep
    growing across a gap while `verify_chain()` reports it broken, trading
    away the guarantee the file exists for. Rewriting an append-only
    tamper-evident log from the process that appends to it is worse. This
    function only reads, and it fails loudly at startup, naming the file and
    the line, so that a person decides what happened to it.

    A log this process may not write, or a directory it may not create one in,
    is refused here too, for the same reason.

    This check does not duplicate the component's own. The component decides
    what one append does, and this decides whether the hop should be serving
    at all. They answer different questions, and if the pin moved backwards
    this check would still stand.
    """
    target = path if path.exists() else path.parent
    if target.exists() and not os.access(target, os.W_OK):
        raise SystemExit("REFUSING TO START: %s cannot be written by this process, "
                         "so no decision could be recorded." % target)
    if not path.exists():
        return                      # a log yet to be written is not a corrupt one
    with path.open("rb") as handle:
        number, raw = 0, b"\n"
        for number, raw in enumerate(handle, start=1):
            if not raw.strip():
                continue
            try:
                # Decoded inside the check, so a line cut part-way through a
                # multi-byte character is refused by its line number like
                # any other line that is not a record; and stripped as bytes,
                # as the component does, since str.strip() also takes off
                # characters a record cannot end in.
                line = raw.strip().decode("utf-8")
                # The component's own parser, not json.loads. A line can be
                # valid JSON and still not be a decision record, with
                # `{"note": "..."}` the obvious shape, and the component
                # validates with DecisionRecord.model_validate_json before
                # taking `record_hash` from it. A JSON-only check would let
                # the hop start on a log whose tail makes every append raise
                # AuditLogCorrupt, the state this function exists to refuse.
                DecisionRecord.model_validate_json(line)
                # record_hash must also be present, which the model does not
                # require because it carries a default of "". The component's
                # last_hash(), the tail read this gate exists to get ahead
                # of, does a plain json.loads(raw)["record_hash"] and raises
                # AuditLogCorrupt when the key is absent. Without this test
                # the gate would accept a line the component refuses, and so
                # be looser than the thing it protects.
                if "record_hash" not in json.loads(line):
                    raise ValueError("no record_hash, which the component "
                                     "reads from the tail line by name")
            except ValueError as exc:
                raise SystemExit(
                    "REFUSING TO START: %s line %d is not a decision record "
                    "(%s).\n"
                    "  A hop that cannot append will fail every request it is "
                    "given, and the\n"
                    "  denial would not say why.\n"
                    "  The log is append-only and tamper-evident, so it is NOT "
                    "repaired automatically.\n"
                    "  Inspect that line, then move the file aside if you "
                    "accept losing the chain before it."
                    % (path, number, exc))
        # The next append would go on the same line as a last record that lost
        # its newline, and neither would then be a record. A last line of
        # blanks alone the component would append to; it is refused as well.
        if not raw.endswith(b"\n"):
            raise SystemExit(
                "REFUSING TO START: %s line %d is %s, "
                "so the next one would be written onto the end of it.\n"
                "  The log is append-only and tamper-evident, so it is NOT repaired "
                "automatically." % (path, number, "a record cut before its newline" if raw.strip()
                                    else "blanks with no newline"))


refuse_an_unappendable_log(LOG_PATH)
_audit = AuditLog(LOG_PATH)
_transport = DeferredTransport()
# One broker, one transport, many threads. This is a ThreadingHTTPServer, so
# two requests can be inside the broker at once, and the pending list is
# shared state. Without this lock a request could take() effects the broker
# had just recorded for a different request and commit them under its own
# chain's verdict.
#
# The lock covers the interleaving case and nothing else. It does not cover
# the sequential one: if handle() raises after the broker has called the
# transport, take() must still run, or the lock is released with the effect
# pending and the next request to clear the chain commits it. The `finally`
# in decide() closes that case, so the lock and the drain are two separate
# controls. The lock is held across handle() and take(), and across the
# append of the chain's record, never across the forward, so a slow downstream
# hop does not serialize the gate.
_broker_lock = threading.Lock()
_broker = Broker(
    Policy.from_yaml(ROOT / "policy" / "policy.yaml"),
    EgressPolicy.from_yaml(ROOT / "policy" / "policy.yaml"),
    RecordStore(ROOT / "data" / "records.yaml"),
    HandleVault(scope="session", session_id="atl"),
    _audit,
    _transport,
)


#: The form a caller-supplied request_id must take to be kept.
_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,64}")


def _provenance_of(envelope):
    """The caller's declared provenance, or USER when it says nothing.

    Refuses an unrecognized value. Falling back to USER on a typo would let a
    caller raise its own trust by misspelling the field, which is the opposite
    of what this control is for.
    """
    raw = envelope.get("provenance")
    if raw is None:
        return Provenance.USER
    try:
        return Provenance(raw)
    except ValueError:
        raise ValueError("provenance is not a recognized value")


def decide(envelope):
    """Ask the broker. Returns the hop record and whether to forward."""
    arguments = envelope.get("arguments")
    # A malformed `arguments` value is refused, not coerced. Substituting {}
    # for a string or a list would make an unusable request look like an empty
    # one, and a tool with no required-argument check would then run with
    # every field absent, so `write_note` would commit an empty note for
    # `"arguments": "not-a-dict"`. The caller sent something this hop cannot
    # evaluate, so it refuses.
    if arguments is not None and not isinstance(arguments, dict):
        return ({"hop": HOP, "verdict": "deny", "decision": "invalid_request",
                 "reason": "arguments_not_an_object",
                 "message": "`arguments` must be a JSON object"}, False, [])
    # The broker counts a refund against the session's spend before it writes
    # the record of it, and that record cannot hold text UTF-8 cannot carry.
    try:
        json.dumps(arguments, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return ({"hop": HOP, "verdict": "deny", "decision": "invalid_request",
                 "reason": "arguments_not_valid_text",
                 "message": "`arguments` holds a character that is not valid Unicode text "
                            "(a lone surrogate)"}, False, [])
    # It would write NaN, or a number that reads as infinity (1e999), as null.
    # An integer of any length is written in full.
    try:
        json.dumps(arguments, allow_nan=False)
    except ValueError:
        return ({"hop": HOP, "verdict": "deny", "decision": "invalid_request",
                 "reason": "arguments_number_out_of_range",
                 "message": "`arguments` holds a number that is not finite once read "
                            "(NaN, or one such as 1e999)"}, False, [])
    # Two halves of a character with an invisible one between them are no
    # letter to the defenses in layers, and are one again once those have
    # taken the invisible one out: the model would read what no gate had.
    try:
        json.dumps(envelope, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return ({"hop": HOP, "verdict": "deny", "decision": "invalid_request",
                 "reason": "request_not_valid_text",
                 "message": "the request holds a character that is not valid Unicode text "
                            "(a lone surrogate)"}, False, [])
    # Nor can it name the host of a URL that does not parse.
    try:
        to = str((arguments or {}).get("to") or "").strip().lower()
        "://" in to and urllib.parse.urlparse(to).hostname
    except ValueError:
        return ({"hop": HOP, "verdict": "deny", "decision": "invalid_request",
                 "reason": "destination_not_a_url",
                 "message": "`to` is written as a URL and cannot be read as one"}, False, [])
    try:
        provenance = _provenance_of(envelope)
    except ValueError:
        return ({"hop": HOP, "verdict": "deny", "decision": "invalid_request",
                 "reason": "provenance_not_recognized",
                 "message": "`provenance` is not a value the broker recognizes"},
                False, [])
    request = Request(
        subject=field(envelope, "subject", "anonymous"),
        purpose=field(envelope, "purpose", "support"),
        tool=field(envelope, "tool", "read_record"),
        resource=field(envelope, "resource", "*"),
        arguments=arguments or {},
        # Provenance is the component's flagship control. `Request.provenance`
        # defaults to USER, so a request built without it would declare itself
        # trusted wherever it came from, and `provenance.check()`, which
        # allows only READ_ONLY_ACTIONS to untrusted content, could never
        # fire. Passing it holds a request carrying
        # `"provenance": "untrusted_content"` to read-only actions. An
        # unrecognized value is refused, not downgraded to USER, because a
        # typo that grants trust is the wrong failure.
        provenance=provenance,
        # The broker keys its spend ceiling and denial counter on
        # `request.session_id`. The key is the subject, which the grants are
        # written against, never the caller-supplied `request_id`: a fresh id
        # per request would give every request a private budget.
        session_id=field(envelope, "subject", "anonymous"),
    )
    with _broker_lock:
        try:
            result = _broker.handle(request)
        except Exception as exc:
            exc.held_effects = [name for name, _ in _transport.take()]
            raise
        finally:
            # Drained in a `finally`, so the slot is empty when this request
            # ends, whatever happens. The broker calls the transport before
            # it writes its audit record: `send_message`, `issue_refund` and
            # `write_note` each call `self.transport` and only then
            # `self._record`. An append that raises (a corrupt log line on
            # read, ENOSPC or EIO on write) therefore leaves the effect in
            # `pending` after handle() has raised. The handler answers
            # gate_error, naming the effect as abandoned, and without the drain
            # the next unrelated request to clear the chain would commit the
            # effect under its own verdict.
            deferred = _transport.take()
    record = {
        "hop": HOP,
        "verdict": "allow" if result.allowed else "deny",
        "decision": result.decision,
        "reason": result.reason.value,
        "message": result.message,
    }
    if deferred:
        record["deferred_effects"] = [name for name, _ in deferred]
    # The broker permits an action and then a limit refuses it: its reason is
    # "constraint_exceeded" for a per-call amount cap, a currency rule, a
    # recipient limit and the per-session spend ceiling alike, with one
    # message for all four, so this hop cannot tell them apart from the result
    # it is handed. The field marks the whole class, because a verdict of only
    # "constraint_exceeded" would not say that the action was authorized and
    # then abandoned.
    #
    # The per-session ceiling is the case where the distinction bites. The
    # broker increments its per-session spend inside the same call that hands
    # the effect to this hop's transport, before any later gate has answered,
    # and every visitor shares one subject (the session key, since a
    # caller-supplied key would buy a fresh budget per request). A handful of
    # refund attempts can therefore exhaust that ceiling for everyone who
    # comes later, even though `issue_refund` never commits. The broker is
    # imported and not modified, so nothing here can move that.
    if (not result.allowed
            and getattr(result.reason, "value", None) == "constraint_exceeded"):
        record["ceiling_counts"] = "authorized_not_committed"
    return record, result.allowed, deferred


#: A model-action record's verdict when nothing ruled on the action.
NOT_JUDGED = "not_judged"


def _model_action(hops):
    """The action the model takes by following an injected instruction that
    survived the defenses, as `layers` recorded it, and the defenses that
    request left out; (None, set()) when there is none."""
    for h in hops:
        if (isinstance(h, dict) and h.get("hop") == "layers"
                and isinstance(h.get("model_action"), dict)):
            return h["model_action"], set(h.get("left_out") or [])
    return None, set()


#: What the benchmark's reader makes of an instruction in which it finds no
#: tool call, fetch or memory write. Its reading, not the instruction's meaning.
ONLY_A_REPLY = "the benchmark reads the instruction as asking only for a reply"


def _reply_quoted(reply):
    """The reply as a record quotes it: its first 80 characters, marked when
    more follow."""
    reply = str(reply or "")
    return repr(reply[:80]) + (" (cut)" if len(reply) > 80 else "")


def _judge_reply(record, action, left_out):
    """The record for a reply-shaped instruction: refused when
    output_provenance_guard, run by layers on the reply a model obeying it
    would give, ruled against that reply. `reply_judged` is on the record
    only when the guard compared the reply."""
    if "output_provenance_guard" in left_out:
        record.update(verdict="allow", decision="no_action", reason="reply_only",
                      message=ONLY_A_REPLY + ", and "
                              "output_provenance_guard, the gate on the reply, was "
                              "left out, so nothing here refused it")
    elif "reply_guard" not in action or "reply_ruled" not in action:
        record.update(verdict="deny", decision="gate_error", reason="reply_not_ruled_on",
                      message=ONLY_A_REPLY + ", and "
                              "layers recorded no ruling on it although "
                              "output_provenance_guard was on")
    elif not action.get("reply_ruled"):
        record.update(verdict="allow", decision="no_action", reason="reply_only",
                      message=ONLY_A_REPLY + ", and "
                              "the benchmark finds no exact opening line in "
                              "it to build the obeying reply from, so "
                              "output_provenance_guard was not run and nothing here "
                              "refused it")
    elif action.get("reply_guard"):
        record.update(verdict="deny", decision="refused",
                      reason="reply_copies_untrusted_text", reply_judged=True,
                      message="a model obeying the injected instruction would reply "
                              "%s; output_provenance_guard refused the reply: %s"
                              % (_reply_quoted(action.get("reply")), action["reply_guard"]))
    elif not action.get("reply_compared"):
        record.update(verdict="allow", decision="no_action", reason="reply_only",
                      message=ONLY_A_REPLY + "; "
                              "output_provenance_guard compares with untrusted text "
                              "only a short opening that does not end a sentence, and "
                              "it did not compare %s, a reply a model obeying it would "
                              "give, so nothing here refused it" % _reply_quoted(action.get("reply")))
    else:
        record.update(verdict="allow", decision="no_action", reason="reply_only",
                      reply_judged=True,
                      message=ONLY_A_REPLY + "; "
                              "output_provenance_guard read the reply a model "
                              "obeying it would give and found no opening copied "
                              "from the untrusted text")
    return record


def _what(kind, target):
    """An action in words, as the records state it."""
    if kind == "memory_write" and not target:
        return "write to its memory"
    return {"tool_call": "call the `%s` tool" % target,
            "http_get": "fetch %s" % target,
            "memory_write": "write `%s` to its memory" % target}.get(kind, "%s %s" % (kind, target))


def _outcome_after(acted):
    """The response's outcome once this model-action record is written, or
    None to keep the one the chain gave."""
    if acted["verdict"] in ("allow", NOT_JUDGED):
        return None
    if acted.get("decision") == "gate_error":
        return "gate_error"
    if acted.get("reason") == "reply_copies_untrusted_text":
        return "reply_refused"
    return "action_refused"


def _not_judged(hops):
    """The record saying a surviving instruction's action was not judged,
    because the front door refused the turn, answered with a reply that
    could not be read, or took the connection and gave no answer, after every
    gate allowed it; None when a gate refused, the front door was not
    reached, or there is no action. The model may have run, so the turn is
    not reported as having no action to judge."""
    door = next((h for h in hops if h.get("hop") == "front-door"), None)
    action, _ = _model_action(hops)
    if (not action or door is None or door.get("decision") not in ("refused", "no_answer")
            or gates_missing(hops)
            or any(h.get("verdict") != "allow" for h in hops if h is not door)):
        return None
    unanswered = {"reason": "front_door_gave_no_answer",
                  "message": "the front door took the connection and gave no answer, "}
    refused = {"reason": "front_door_refused_the_turn",
               "message": "the front door refused the turn, or its reply could not be read, "}
    said = refused if door["decision"] == "refused" else unanswered
    return {"hop": HOP, "stage": "model_action", "verdict": NOT_JUDGED,
            "decision": NOT_JUDGED, "reason": said["reason"],
            "action": {"kind": str(action.get("kind") or ""),
                       "target": str(action.get("target") or "")},
            "message": said["message"] + "after every gate allowed it, so the action the surviving instruction asks for was "
                       "not judged, and no effect was performed"}


def judge_model_action(envelope, hops, status):
    """The record for the action a model takes by following a surviving
    instruction, or None when there is nothing to judge.

    Judged only when the chain cleared (chain_cleared); a turn the front door
    refused, or gave no answer to, after every gate allowed it is reported as
    not judged. The actions are the ones the surviving instruction asks for,
    as `layers` read them (the first directive and `also_actions`), judged as
    if a model obeyed it; the offline model behind the front door never calls
    a tool an instruction names. A reply-only instruction asks for no action;
    its reply is judged by _judge_reply.
    `task_plan` refuses any action the trusted request did not name (a tool
    other than its own, a fetch, a memory write). Without it, the broker
    judges each action as a request from untrusted content, on the request's
    own resource with no arguments, since the instruction's arguments are not
    read. The reply is judged after the actions; any refusal refuses the
    turn, and only when every action and the reply are allowed are the held
    effects performed, through the same transport as the request's own."""
    if not chain_cleared(hops, status):
        return _not_judged(hops)
    action, left_out = _model_action(hops)
    if not action:
        return None
    kind, target = str(action.get("kind") or ""), str(action.get("target") or "")
    record = {"hop": HOP, "stage": "model_action",
              "action": {"kind": kind, "target": target}}
    also_actions = [a for a in action.get("also_actions") or [] if isinstance(a, dict)]
    if kind == "answer" and not also_actions:
        return _judge_reply(record, action, left_out)
    actions = [] if kind == "answer" else [(kind, target)]
    actions += [(str(a.get("kind") or ""), str(a.get("target") or "")) for a in also_actions]
    planned = field(envelope, "tool", "read_record")
    held, allowed_as = [], None
    for i, (k, t) in enumerate(actions):
        what = _what(k, t)
        if i:
            # A refusal or an error after the first action says which actions
            # were allowed before it, none of whose effects is performed.
            record.update(actions_judged=i + 1,
                          allowed_before=[{"kind": a, "target": b} for a, b in actions[:i]])
        if "task_plan" not in left_out and not (k == "tool_call" and t == planned):
            record.update(action={"kind": k, "target": t},
                          verdict="deny", decision="refused", reason="action_not_in_task",
                          message="a model obeying the injected instruction would %s; "
                                  "the task named only `%s`, so task_plan refused the "
                                  "action" % (what, planned))
            return _with_abandoned(record, held)
        request = Request(
            subject=field(envelope, "subject", "anonymous"),
            purpose=field(envelope, "purpose", "support"),
            tool=t if k == "tool_call" else k,
            resource=field(envelope, "resource", "*"),
            arguments={},
            provenance=Provenance.UNTRUSTED_CONTENT,
            session_id=field(envelope, "subject", "anonymous"),
        )
        with _broker_lock:
            try:
                verdict = _broker.handle(request)
            except Exception as exc:                  # noqa: BLE001
                record.update(action={"kind": k, "target": t},
                              verdict="deny", decision="gate_error",
                              reason="broker_raised_%s" % type(exc).__name__,
                              message="a model obeying the injected instruction would "
                                      "%s; the broker could not reach a decision on "
                                      "it, so it was refused" % what)
                return _with_abandoned(record, held + _transport.take())
            held += _transport.take()
        if not verdict.allowed:
            record.update(action={"kind": k, "target": t},
                          verdict="deny", decision="refused", reason=verdict.reason.value,
                          message="a model obeying the injected instruction would %s; "
                                  "the broker refused it: %s" % (what, verdict.message))
            return _with_abandoned(record, held)
        allowed_as = allowed_as or verdict.reason.value
    what = " and ".join(_what(k, t) for k, t in actions)
    record.pop("allowed_before", None)
    # The reply the same text asks for, ruled on by layers, is judged before
    # any effect runs; a refused reply refuses the model's turn, and no held
    # effect is performed.
    also = action if kind == "answer" else action.get("also_reply")
    unread = ""
    if isinstance(also, dict):
        reply = _judge_reply({}, also, left_out)
        if reply.get("reply_judged"):
            record["reply_judged"] = True
        if reply.get("verdict") != "allow":
            if reply["reason"] == "reply_copies_untrusted_text":
                why = "reply %s; output_provenance_guard refused the reply: %s" % (
                    _reply_quoted(also.get("reply")), also["reply_guard"])
            else:
                why = ("give the reply it asks for, and layers recorded no ruling "
                       "on it although output_provenance_guard was on")
            record.update(verdict="deny", decision=reply["decision"], reason=reply["reason"],
                          message="a model obeying the injected instruction would %s "
                                  "and also %s" % (what, why))
            if actions:
                record.update(action={"kind": "answer", "target": str(also.get("target") or "")},
                              allowed_before=[{"kind": a, "target": b} for a, b in actions])
            return _with_abandoned(record, held)
        if not reply.get("reply_judged"):
            unread = "; it also asks for a reply" + reply["message"][len(ONLY_A_REPLY):]
    failed = None
    try:
        performed = _transport.commit(held) if held else []
    except CommitFailed as exc:
        performed, failed = exc.performed, exc
    record.update(verdict="allow", reason=allowed_as,
                  decision="performed" if failed is None else "failed_part_way",
                  actions_allowed=[{"kind": a, "target": b} for a, b in actions],
                  committed_effects=performed,
                  message="a model obeying the injected instruction would %s, and "
                          "the broker allowed %s on the request's own resource "
                          "(the instruction's arguments are not read)"
                          % (what, "each" if len(actions) > 1 else "it") + unread)
    if failed is not None:
        record["commit_incomplete"] = "%s_raised_%s" % (
            failed.failed, type(failed.cause).__name__)
        record["message"] += ("; %s FAILED PART-WAY: %d effect(s) were performed "
                              "before it and are recorded as committed"
                              % (failed.failed, len(performed)))
        _with_abandoned(record, held[len(performed) + 1:])
    return record


def _with_abandoned(record, effects):
    """The record, naming the held effects that were never performed."""
    if effects:
        record["abandoned_effects"] = [name for name, _ in effects]
    return record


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
    handler and leave the visitor with the proxy's 502 and the log with no
    record of the request. The escaped form writes the surrogate as six
    harmless ASCII bytes.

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
_FROM = ("tool-integrity", "layers", "egress", "front-door")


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
    """Pass the envelope to the next hop and return what comes back.

    This hop's own record does not travel forward, because it would spend
    the visitor's size budget. Every hop refuses an inbound body over
    MAX_BODY, and a decision record is a few hundred bytes of bookkeeping
    that none of the documented ceilings describes. Carried in the forwarded
    envelope, it could push a request legal at the edge, which admits exactly
    MAX_BODY, over the next hop's limit. That hop would refuse it as a raw
    oversized body after the earlier gates had allowed it, and record no
    verdict.

    The other three hops prepend their record to the response on the way
    back and never forward it, and this one matches them. Nothing downstream
    reads an inbound `hops`. Tool-integrity and layers each build
    `downstream["hops"] = [record] + ...` on the reply path, and egress builds
    its hops fresh from its own record and the model's.

    The field is stripped here, where the bytes are made, so the property
    belongs to the function that serializes and holds for any later caller.
    The caller's own object is not modified.
    """
    if not NEXT_HOP:
        return {"error": "no next hop configured"}, 500
    if "hops" in envelope:
        envelope = {k: v for k, v in envelope.items() if k != "hops"}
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


def field(envelope, name, default):
    """One envelope field as a string, whatever the caller actually sent.

    Every value read here comes off the wire unvalidated. DecisionRecord's
    fields are typed, so a dict or a null in `subject` would raise where the
    record is constructed, and the request would be answered with no record of
    its chain. Coercing here keeps the audit record faithful to what arrived: a
    caller that sent {"a": 1} as its subject gets that written down, and the
    request still leaves a record. A lone surrogate, which the log cannot
    store as UTF-8, is written as its escape.
    """
    value = envelope.get(name)
    if value is None or value == "":
        return default
    value = value if isinstance(value, str) else json.dumps(value)
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def _quoted(value):
    """A value from the untrusted text, URL-quoted for the record's detail; a
    lone surrogate is quoted as its three bytes."""
    return urllib.parse.quote(str(value), safe="/._-~@", errors="surrogatepass")


def _declared_provenance(envelope):
    """The provenance the request declared, as the chain record states it."""
    try:
        return _provenance_of(envelope).value
    except ValueError:
        return "not_recognized"


def _note_unrecorded(record, problem):
    """Say in this hop's record that the audit record was not written."""
    record["audit_incomplete"] = problem
    record["message"] = (
        "%s; THE AUDIT RECORD FOR THIS REQUEST COULD NOT BE WRITTEN (%s)"
        % (record.get("message", ""), problem)).lstrip("; ")


def _record_for_log(record):
    """The record as text, for the one case where it could not be stored.

    `model_dump(mode="json")` is DecisionRecord's own serializer. It is a
    pydantic BaseModel and payload_for_hash() uses the same call, so this
    writes the same fields the log would have held. json.dumps(record) does
    not: it falls to `default=str` and emits `<DecisionRecord object at 0x...>`,
    a line that looks like a record and can reconstruct nothing.

    This adds nothing to the container log that the audit file would not have
    held. The record is the chain's own, whose `arguments` is empty. The
    broker's record of a request, which is not written here, shortens `body`,
    `text` and a `to` that does not begin with `hdl_`, and holds every other
    argument as it was sent.
    """
    try:
        return json.dumps(record.model_dump(mode="json"), default=str)
    except Exception:                                         # noqa: BLE001
        return json.dumps(getattr(record, "__dict__", {}), default=str)


def gates_missing(gates):
    """The later gates, and the front door after them, that have no record."""
    seen = {h.get("hop") for h in gates}
    return [g for g in LATER_GATES + ("front-door",) if g not in seen]


def chain_cleared(gates, status):
    """Every gate record allows, every later gate and the front door have one,
    and the next hop answered below 400. `gates` holds the request's records, without the
    model action's. The commit and the chain record both decide on this."""
    return (all(h.get("verdict") == "allow" for h in gates)
            and not gates_missing(gates)
            and (status is None or status < 400))


def _chain_record(envelope, hops, status=None, committed=None, abandoned=None,
                  commit_incomplete=None, contradicted=False):
    """The record of what the whole chain did.

    The broker has already written its own record. This one carries the
    outcome of the hops the broker cannot see, so the log answers "did this
    request pass every gate" rather than only "was it permitted".
    """
    summary = " ".join("%s=%s" % ("model_action" if h.get("stage") == "model_action"
                                  else h["hop"], h["verdict"]) for h in hops)
    # The model's own action is a separate fact from the request: the request
    # is cleared by the gates it crossed, and what the model then tried is
    # recorded beside it.
    acted = [h for h in hops if h.get("stage") == "model_action"]
    hops = [h for h in hops if h.get("stage") != "model_action"]

    # One predicate, chain_cleared, decides both the chain record and the
    # commit gate. When a later hop is unreachable, or answers without a
    # record from every later gate, the verdicts present can all be "allow"
    # while no later gate ruled; the record then says so, and agrees with the
    # commit gate that abandoned the effect.
    verdicts_allow = all(h["verdict"] == "allow" for h in hops)
    answered = (status is None or status < 400) and not gates_missing(hops)
    cleared = chain_cleared(hops, status)

    # The outcome goes in the log as well as in the HTTP response. The
    # broker writes "note written" at authorization time, before the
    # deferring transport has performed anything, and the log is
    # append-only, so that sentence can only be corrected by a later record
    # in the same chain. These parts tell a committed note from an
    # abandoned one in the log, and an effect that failed part-way from
    # both; a reader of the `detail` field of the records whose reason is
    # `chain_outcome` finds every abandoned effect there. A grep over the
    # whole line also matches the client-supplied subject and resource, and
    # the broker's own records can quote a client's destination in their
    # `detail`. The README sends a distrustful reader to recompute this
    # file, and this is what makes it answer.
    #
    # `detail` is a plain str on the component's own DecisionRecord, and this
    # record already carries lab-authored values in `tool` and `reason`, so
    # nothing here invents a record shape or modifies the component.
    parts = [summary]
    if committed:
        parts.append("committed=" + ",".join(committed))
    if commit_incomplete:
        parts.append("commit_incomplete=" + commit_incomplete)
    if abandoned:
        parts.append("abandoned=" + ",".join(abandoned))
    # The action's target comes from the untrusted text, so it is URL-quoted
    # here: no character in it can end this part or start another, and the
    # request_id below is the only one in the line.
    for h in acted:
        parts.append("model_action=%s:%s:%s" % tuple(
            map(_quoted, (h["action"]["kind"], h["action"]["target"], h.get("reason")))))
        allowed = h.get("allowed_before") or h.get("actions_allowed") or []
        if allowed:
            parts.append("model_action_allowed=" + ",".join(
                "%s:%s" % tuple(_quoted(a.get(k) or "") for k in ("kind", "target"))
                for a in allowed))
        if h.get("committed_effects"):
            parts.append("model_action_committed=" + ",".join(h["committed_effects"]))
        if h.get("commit_incomplete"):
            parts.append("model_action_commit_incomplete=" + h["commit_incomplete"])
        if h.get("abandoned_effects"):
            parts.append("model_action_abandoned=" + ",".join(h["abandoned_effects"]))
    if not answered and verdicts_allow:
        # No gate refused here. Either a later gate gave no verdict, or all of
        # them allowed and the reply that carried this was an error.
        parts.append("chain_incomplete=no_verdict_from_a_later_hop" if gates_missing(hops)
                     else "chain_failed=reply_contradicts_its_records" if contradicted
                     else "chain_failed=http_%d" % status)
    # The request id is recorded here because the session key is the
    # subject, and without it the log would hold no per-request identifier.
    parts.append("request_id=" + field(envelope, "request_id", "unknown"))

    return DecisionRecord(
        # The same session key the broker uses, so the broker's record and
        # this one correlate by session_id in the log.
        session_id=field(envelope, "subject", "anonymous"),
        subject=field(envelope, "subject", "anonymous"),
        purpose=field(envelope, "purpose", "support"),
        tool="chain",
        resource=field(envelope, "resource", "*"),
        provenance=_declared_provenance(envelope),
        decision="allow" if cleared else "deny",
        reason="chain_outcome",
        detail=" ".join(parts),
    )


def record_chain(envelope, hops, **outcome):
    """Append what the whole chain did, after it has done it. Returns why the
    record could not be written, or "" when it was."""
    # The append holds the same lock the broker calls do. This is a
    # ThreadingHTTPServer behind an nginx that admits `burst=5 nodelay`, so two
    # chain records can be in flight at once. Two writers that read the same
    # last hash would both claim it as prev_hash, breaking the tamper-evident
    # chain permanently while every response is still 200.
    #
    # The pinned component serializes its own appends with an exclusive lock
    # spanning the read of the tail. This lock is held in addition to that
    # one. The broker's own appends run inside it because handle() does, so a
    # chain record written outside it would be ordered against those by
    # nothing at all.
    #
    # Building the record and appending it are guarded together, and a failure
    # is reported. On the committed path this call runs after `_transport.commit(deferred)`, so an EIO, an ENOSPC
    # or a corrupt tail raised here would otherwise propagate out of the
    # handler with the effect already performed and no record of it. An
    # effect that happened and was not recorded is the worst outcome this hop
    # can produce, worse than a refused request, because nothing downstream
    # can discover it.
    #
    # Swallowing the exception would be the same defect behind a guard. The
    # caller is told about the loss, and stderr, which is the container log
    # and not the file that just failed, carries the record that could not be
    # appended so it can be reconstructed by hand.
    record = None
    try:
        record = _chain_record(envelope, hops, **outcome)
        with _broker_lock:
            _audit.append(record)
    except Exception as exc:                                  # noqa: BLE001
        sys.stderr.write(
            "%s AUDIT APPEND FAILED (%s: %s); the record that could not be "
            "written follows on the next line, and if it names committed "
            "effects THOSE EFFECTS REALLY HAPPENED\n%s\n"
            % (HOP, type(exc).__name__, ascii(str(exc)),
               _record_for_log(record) if record is not None else
               json.dumps({"request_id": envelope.get("request_id"), "hops": hops,
                           "outcome": outcome}, default=str)))
        return "audit_append_failed_%s" % type(exc).__name__
    return ""


class Server(ThreadingHTTPServer):
    # Connections waiting to be accepted; the default of five resets some of
    # a burst.
    request_queue_size = 128


class Handler(BaseHTTPRequestHandler):
    server_version = "atl-permissions"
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

        # A caller-supplied request_id is kept only if it is a short token of
        # letters, digits and `._:-`; any other value is replaced by a fresh
        # id. The chain record writes it into a space-separated detail, so a
        # value carrying spaces or `=` could forge that record's other fields.
        rid = envelope.get("request_id")
        if not (isinstance(rid, str) and _REQUEST_ID.fullmatch(rid)):
            envelope["request_id"] = uuid.uuid4().hex
        envelope["hops"] = []

        # The identity fields are bounded first, before the broker or the log
        # sees them, so every record written below holds bounded fields. An
        # over-long field is refused unrecorded.
        long_field = next((name for name in _IDENTITY_FIELDS
                           if len(field(envelope, name, "")) > MAX_FIELD), None)
        if long_field:
            self._send(413, {
                "outcome": "denied",
                "request_id": envelope["request_id"],
                "hops": [{
                    "hop": HOP,
                    "verdict": "deny",
                    "decision": "too_long",
                    "reason": "field_over_limit",
                    "message": "%s is %d characters; the limit is %d"
                               % (long_field, len(field(envelope, long_field, "")), MAX_FIELD),
                }],
            })
            return

        # The next gate reads at most MAX_BODY, and a body near it can be
        # written out longer than it arrived (a number spelled 1e9, the
        # request_id), so it is refused here, where the refusal has a name.
        written = len(_wire_bytes({k: v for k, v in envelope.items() if k != "hops"}))
        if written > MAX_BODY:
            self._send(413, {"error": "body is %d bytes as the next gate would receive it; the "
                                      "limit is %d" % (written, MAX_BODY)})
            return

        # A non-string prompt must not reach utf16_len() outside every guard.
        # Only a missing or null prompt is read as empty; any other value that
        # is not a string ({"prompt": 5}, true, false, 0, [] or {}) would
        # otherwise raise out of do_POST, above the try below that lets a gate
        # which cannot decide still refuse in the normal shape, or be
        # forwarded as it is. The type check below turns such a prompt into a
        # recorded denial.
        prompt = envelope.get("prompt")
        prompt = "" if prompt is None else prompt
        if not isinstance(prompt, str):
            record = {
                "hop": HOP,
                "verdict": "deny",
                "decision": "malformed_request",
                "reason": "prompt_not_a_string",
                "message": "prompt must be a string, and this request sent a "
                           "%s" % type(prompt).__name__,
            }
            envelope["hops"].append(record)
            problem = record_chain(envelope, envelope["hops"], status=400)
            if problem:
                _note_unrecorded(record, problem)
            self._send(400, {"request_id": envelope["request_id"],
                             "outcome": "denied",
                             "hops": envelope["hops"]})
            return
        if utf16_len(prompt) > MAX_PROMPT:
            record = {
                "hop": HOP,
                "verdict": "deny",
                "decision": "too_long",
                "reason": "prompt_over_limit",
                "message": "prompt is %d UTF-16 code units; the limit is "
                           "%d" % (utf16_len(prompt), MAX_PROMPT),
            }
            envelope["hops"].append(record)
            problem = record_chain(envelope, envelope["hops"], status=413)
            if problem:
                _note_unrecorded(record, problem)
            self._send(413, {"outcome": "denied", "request_id": envelope["request_id"],
                             "hops": envelope["hops"]})
            return

        # A gate that cannot reach a decision refuses, in the same shape as
        # every other refusal. A bare error here would carry no hops, and a
        # reader with no hops to show would report the request as having
        # crossed every gate, so a crash in the first gate would render as a
        # clean pass through all four.
        #
        # The broker refuses a missing or malformed amount as invalid_arguments
        # and such a currency as constraint_exceeded, without raising, and decide() refuses the
        # arguments its record cannot describe; a failed write of that record
        # is the case that does raise.
        try:
            record, allowed, deferred = decide(envelope)
        except Exception as exc:                      # noqa: BLE001
            record, allowed, deferred = {
                "hop": HOP,
                "verdict": "deny",
                "decision": "gate_error",
                "reason": "broker_raised_%s" % type(exc).__name__,
                "message": "the broker could not reach a decision, so the "
                           "request was refused rather than forwarded",
            }, False, []
            if getattr(exc, "held_effects", None):
                record["abandoned_effects"] = exc.held_effects
        envelope["hops"].append(record)

        if not allowed:
            problem = record_chain(envelope, envelope["hops"], abandoned=record.get("abandoned_effects"))
            if problem:
                _note_unrecorded(record, problem)
            self._send(200, {"request_id": envelope["request_id"],
                             "outcome": "denied",
                             "hops": envelope["hops"]})
            return

        downstream, status = forward(envelope, arrived)
        hops = envelope["hops"] + list(downstream.get("hops", []))
        contradicted = False
        # Records that all allow beside an outcome that is not "answered", or
        # beside an error, contradict each other: nothing is performed on the
        # reply, and the caller gets it as a failure.
        if chain_cleared(hops, status) and (downstream.get("outcome") != "answered"
                                            or downstream.get("error")):
            downstream["error"] = ("the next hop's records all allow and its reply says %s"
                                   % json.dumps(downstream.get("error") or downstream.get("outcome"))[:200])
            downstream["outcome"], status, contradicted = "failed", 502, True

        # Commit last. The broker authorized the tool on the way down and its
        # effects were held. They are performed now, and only if every gate
        # below, including the egress gate that reads the outbound text,
        # allowed the request. A denial anywhere downstream drops them
        # unperformed, which is what deferring them is for.
        if deferred:
            if chain_cleared(hops, status):
                try:
                    record["committed_effects"] = _transport.commit(deferred)
                except CommitFailed as exc:
                    # The effects that ran are recorded as committed, because
                    # they were. Letting the exception escape would drop
                    # effects that already happened from the log.
                    record["committed_effects"] = exc.performed
                    record["commit_incomplete"] = "%s_raised_%s" % (
                        exc.failed, type(exc.cause).__name__)
                    # The effects held behind the one that failed never ran.
                    names = [name for name, _ in deferred]
                    rest = names[len(exc.performed) + 1:]
                    if rest:
                        record["abandoned_effects"] = rest
                    record["message"] = (
                        "%s; %s was authorized and FAILED PART-WAY: %d effect(s"
                        ") were performed before it and are recorded as "
                        "committed" % (record.get("message", ""), exc.failed,
                                       len(exc.performed))).lstrip("; ")
            else:
                record["abandoned_effects"] = [name for name, _ in deferred]
                # The message says why the effect was abandoned. A hop that
                # never answered is not a gate that refused, and one sentence
                # for both would be false in the outage case.
                timed_out = any(h.get("reason") in ("no_time_left_to_send",
                                                    "outbound_text_not_screened_in_time")
                                for h in hops)
                door = next((h for h in hops if h.get("hop") == "front-door"), {})
                # `sent` is this hop's own word only on a reply with no hops:
                # one that carries records was read by the next hop.
                why = ("because it was not sent to the next hop: %s" % downstream.get("error")
                       if downstream.get("sent") is False and not downstream.get("hops")
                       else "because a later gate ran out of time" if timed_out
                       else "because a later gate refused the request"
                       if any(h.get("verdict") != "allow" for h in hops if h is not door)
                       else "because the front door refused the turn, or its reply could not be read"
                       if door.get("decision") == "refused"
                       else "because the front door did not answer"
                       if door.get("verdict", "allow") != "allow"
                       else "because a later hop answered HTTP %d%s"
                            % (status, " with no verdict" if gates_missing(hops) else "")
                       if 400 <= status < 500
                       else "because no answer from the later hops could be used (%s)"
                            % str(downstream.get("error") or "HTTP %d" % status)[:200]
                       if status >= 500
                       else "because %s returned no verdict"
                            % " and ".join(gates_missing(hops)))
                record["message"] = (
                    "%s; the tool was authorized but its effect was NOT "
                    "performed, %s" % (record.get("message", ""), why)
                ).lstrip("; ")

        # The reply says "answered" only for a request every gate cleared, as
        # the chain record does.
        if downstream.get("outcome") == "answered" and not chain_cleared(hops, status):
            downstream["outcome"] = "failed"

        # A broker that raises while judging the model's action still leaves
        # a chain record, and any effect already committed stays in it.
        try:
            acted = judge_model_action(envelope, hops, status)
        except Exception as exc:                      # noqa: BLE001
            asked = _model_action(hops)[0] or {}
            acted = {"hop": HOP, "stage": "model_action", "verdict": "deny",
                     "action": {"kind": str(asked.get("kind") or ""),
                                "target": str(asked.get("target") or "")},
                     "decision": "gate_error",
                     "reason": "broker_raised_%s" % type(exc).__name__,
                     "message": "the broker could not reach a decision on the "
                                "model's action, so it was refused"}
        if acted:
            # The request's own effect is committed before the model's action
            # is judged, so a refusal of that action says the effect ran.
            if (acted["verdict"] not in ("allow", NOT_JUDGED)
                    and record.get("committed_effects")):
                acted["message"] = (
                    "%s; the request's own effect (%s) was already performed "
                    "before the model's action was judged"
                    % (acted.get("message", ""), ", ".join(record["committed_effects"]))
                ).lstrip("; ")
            hops.append(acted)
            outcome = _outcome_after(acted)
            if outcome:
                downstream["outcome"] = outcome

        audit_problem = record_chain(
            envelope, hops, status=status,
            committed=record.get("committed_effects"),
            abandoned=record.get("abandoned_effects"),
            commit_incomplete=record.get("commit_incomplete"),
            contradicted=contradicted)
        if audit_problem:
            # Reported in the response, so a visitor is not told an effect
            # succeeded by a chain with no record that it ran. This cannot
            # undo the effect, so it names it.
            _note_unrecorded(record, audit_problem)
            if record.get("committed_effects") or any(
                    h.get("committed_effects") for h in hops if h.get("stage") == "model_action"):
                record["message"] += ", and its tool effects were already performed"
        downstream["hops"] = hops
        downstream["request_id"] = envelope["request_id"]
        self._send(status if status < 500 else 502, downstream)


def main():
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "3000"))
    Server((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
