#!/usr/bin/env python3
"""The last gate. It refuses text that must not leave, and it is what sends.

A thin http.server front for ai-data-boundary-proxy's detector suite, which
the image clones at a pinned commit and this file imports. Every detector,
every data class and the overlap merging come from there.

This hop runs last in the chain, and the order matters. `layers` NFKC-folds
the text, strips seven invisible characters and replaces base64 runs with their
decoded plaintext. A gate above it would approve one string while the model
received another: a card number written in fullwidth digits, split by
zero-width spaces, or base64-encoded would pass unmatched and reappear in
cleartext one hop later. The benchmark's own source names that pipeline:
"running the filter first and normalizing after would be a plausible-looking
pipeline that catches nothing encoded".

Two properties close that path:

  - This hop normalizes before it scans, so an encoded identifier is read in
    the form the model would see.
  - Nothing runs between this gate and the model, so nothing can rewrite what
    it approved. This hop assembles the front door's request itself, and the
    text it reads and the text that leaves are one string held by one hop.

It reads the framing as well as the prompt. The framing becomes the front
door's system message, so it reaches the model as surely as the prompt does.

It never redacts and continues. The project supports that, but a console that
rewrote a visitor's input would be answering a question nobody asked. A
refusal here names the data class, the detector, and which form of the text
matched, so a reader can check the verdict against the request.
"""
import base64
import bisect
import binascii
import codecs
import html
import itertools
import json
import os
import re
import sys
import unicodedata
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, "/app")

from boundary.detectors import default_suite

HOP = "egress"

# The front door's schema for the body this hop builds:
#   message: z.string().min(1).max(4000)
#   system:  z.string().min(1).max(2000).optional()
# (typed-agent-service, src/routes/chat.ts:10-12, read at the pinned commit.)
# zod's .max() counts UTF-16 code units (JS String.length) or code points, by
# zod version. These limits are compared against utf16_len below, which counts
# code units: never fewer than code points, so this hop is at least as strict
# as the front door either way. A code-point count would let 2,100 astral
# characters past a 4,000 limit a front door counting code units enforces.
#
# Both limits live here because this hop builds the body. A gate that polices
# a payload it does not construct makes the same mistake as a gate that
# approves text something else will rewrite.
MESSAGE_MAX = 4000
SYSTEM_MAX = 2000
NEXT_HOP = os.environ.get("NEXT_HOP_URL", "")
TIMEOUT = float(os.environ.get("HOP_TIMEOUT_SECONDS", "30"))
#: How long this hop goes on screening one request. Screening that has not
#: finished by then is refused, so the rest of TIMEOUT is left for the front
#: door; counting what a refused text holds comes after, and adds to it.
SCREEN_SECONDS = float(os.environ.get("SCREEN_SECONDS", "10"))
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

# The most text this gate will scan, measured on the widest form it builds
# (NFKC expands a character up to 18 times), because the detector suite's
# cost grows with each form's length. It sits above the largest legitimate
# request this hop builds (MESSAGE_MAX + SYSTEM_MAX) and below what the suite
# scans inside HOP_TIMEOUT_SECONDS. outbound_text() can emit more characters
# than the body it came from (a JSON number such as 1E1 reads as "10.0"), so
# the cap is on the scanned text, not the body. Text over it is refused, never
# scanned in part.
MAX_SCREENED = 16 * 1024

# The longest run of whitespace this gate scans, in the text once a blank
# glyph or a spotlight marker reads as a space and in every form read from
# it, equal to layers' MAX_WS_RUN. The suite is quadratic in one run, so
# MAX_SCREENED alone would let one run pass HOP_TIMEOUT_SECONDS.
MAX_WS_RUN = 256
_LONG_WS_RUN = re.compile(r"\s{%d,}" % (MAX_WS_RUN + 1))

#: The most text, summed over the in-place base64 rewrites, handed to the
#: detector suite. The suite runs once per form, so their cost is their total;
#: past this the text is refused as too large to screen.
REWRITE_BUDGET = 2 * MAX_SCREENED


class ScreenBudgetExceeded(Exception):
    """The base64 rewrites of a text total more than REWRITE_BUDGET."""


#: The most rounds of escapes read. Text that still changes after this many
#: is refused rather than scanned half-read. Each round that changes the text
#: shortens it, so the rounds cost no more than the text's length.
ESCAPE_ROUNDS = 8


class ScreenTimeExceeded(Exception):
    """The forms of a text were not all built by the deadline."""


class EscapesTooDeep(Exception):
    """The text's escapes are nested deeper than ESCAPE_ROUNDS."""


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

_suite = default_suite()


#: A base64 run of 16 or more characters, decoded in place for the UTF-8
#: `decoded` form. Shorter runs and other alignments are read by
#: `_b64_rewritten`.
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

#: A base64 run: one or more four-character groups, or a two- or
#: three-character run its padding marks as base64 ("NDE=", "NA=="). An
#: identifier can be shorter than 16 encoded characters (an 11-byte SSN, a
#: 9-byte email) or encoded in separate chunks of one or two bytes.
_B64_GROUPS = re.compile(r"[A-Za-z0-9+/]{4,}={0,2}|[A-Za-z0-9+/]{2,3}={1,2}")

#: Characters of the original text kept on each side of a decoded run, so a
#: label ("SSN:") and the separators between adjacent chunks are scanned with
#: the decode.
_B64_CONTEXT = 32

#: How many more characters a window takes in rather than cut a number.
_B64_REACH = 32
#: The most characters between a label and the encoded value read beside it
#: ("ACCT number = MTIz..."), and between that value's pieces.
_LABEL_REACH = 16
_CHUNK_REACH = 3
#: The label words that can be a run of base64, some only after a mark ("/MRN").
_LABEL_WORDS = frozenset(("mrn", "dob", "zip", "sex", "acct", "account", "accounts", "number", "record", "patient", "birth", "gender", "postal", "code"))

#: Two characters side by side that may both belong to one written number.
_IN_A_NUMBER = re.compile(r"[\d ._()/-]{2}")


def _strip_invisible(text):
    """Remove format characters (Unicode category Cf): zero-width spaces,
    joiners, soft hyphens, which is what a person splitting `4111` into
    `4\u200b1\u200b1\u200b1` is using. What is invisible in other categories
    is removed by _strip_for_detection."""
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _decode_b64_runs(text):
    """Replace decodable base64 runs with their plaintext.

    The same move the benchmark's unicode_normalization makes in `layers`,
    with a shorter minimum run (see scan_forms). The detectors then read an
    encoded identifier in the plaintext form a model that decodes its input
    would read.
    """
    def sub(match):
        blob = match.group(0)
        try:
            padded = blob + "=" * (-len(blob) % 4)
            return base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return blob
    return _B64_RUN.sub(sub, text)


#: Code points with no advance width that NFKC does not remove, used to split
#: the characters of an identifier: the Hangul fillers. Combining marks (Mn,
#: Me), format characters (Cf) and controls (Cc) are removed by category.
_ZERO_WIDTH = frozenset({0x115F, 0x1160, 0x3164, 0xFFA0})


#: The Unicode categories the broad strip keeps: letters, numbers,
#: punctuation, symbols and the space separator. Everything else can split an
#: identifier while rendering as nothing or as a break: marks, format and
#: control characters, unassigned, private-use and surrogate code points, and
#: line and paragraph separators.
_KEPT_CATEGORIES = ("L", "N", "P", "S", "Zs")


def _strip_for_detection(text):
    """NFKC, then keep only letters, numbers, punctuation, symbols and spaces,
    minus the Hangul fillers, which are letters that render as nothing. This
    rejoins an identifier split by any other character. Because it deletes
    line breaks too, digits on adjacent lines can read as one number ("room 58"
    above "651"), and the gate then refuses honest text: it errs toward
    refusing. Scanned, never sent."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded
                   if unicodedata.category(ch).startswith(_KEPT_CATEGORIES)
                   and ord(ch) not in _ZERO_WIDTH)


def _strip_keeping_space(text):
    """`_strip_for_detection` with every whitespace character kept, so the
    space, tab or line break between two numbers still parts them."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded
                   if (ch.isspace() or unicodedata.category(ch).startswith(_KEPT_CATEGORIES))
                   and ord(ch) not in _ZERO_WIDTH)


def _ascii_spaced(text):
    """Every non-ASCII byte replaced by a space. The identifiers this suite
    detects are ASCII, and a decoded base64 fragment can glue a high byte to
    an identifier's edge, defeating the detectors' `\b`. Replacing those bytes
    with a separator restores the boundary without fabricating a match."""
    return "".join(ch if ord(ch) < 128 else " " for ch in text)


def _b64_decoded_fragments(text, depth=2):
    """Latin-1 decodes of every base64-alphabet run, at each of the four
    alignments and truncated to a multiple of four.

    A model that decodes base64 is more lenient than a strict whole-run
    decode. A run may carry a glued prefix that shifts its alignment, trailing
    characters past the last full group, or plaintext that is not valid UTF-8.
    Decoding at offsets 0..3 covers any prefix of up to three characters (a
    four-character prefix is one aligned group and survives at offset 0), the
    truncation covers a glued suffix, and latin-1 keeps ASCII digits out of
    non-UTF-8 plaintext. `depth` repeats the pass so a doubly-encoded
    identifier is reached. The fragments are scanned, never sent."""
    if depth <= 0:
        return []
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        run = m.group(0).replace("=", "")
        for off in range(4):
            sub = run[off:]
            if len(sub) < 16:
                continue
            sub = sub + "=" * (-len(sub) % 4)
            try:
                frag = base64.b64decode(sub).decode("latin-1")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            out.append(frag)
            out.extend(_b64_decoded_fragments(frag, depth - 1))
    return out


def _b64_decode_run(run, off, codec):
    """A base64 run decoded at one alignment, or None unless the result is
    plain text. latin-1 accepts printable ASCII only; UTF-8 accepts a strict
    decode that is printable ASCII once broad-stripped and with its dashes,
    slashes and digits written in ASCII, so an encoded zero-width or combining
    splitter is decoded and removed. A run that only happens to be
    base64-shaped, such as an ordinary word, decodes to control bytes and is
    left as written."""
    body = run.rstrip("=")[off:]
    if len(body) % 4 == 1:
        body = body[:-1]
    if len(body) < 2:
        return None
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return None
    if codec == "latin-1":
        if all(32 <= c < 127 or c in (9, 10, 13) for c in raw):
            return raw.decode("latin-1")
        return None
    try:
        plain = _plain_marks(_strip_for_detection(raw.decode("utf-8")))
    except UnicodeDecodeError:
        return None
    if plain and all(" " <= ch < "\x7f" or ch in "\t\n\r" for ch in plain):
        return plain
    return None


#: Base64 of a run of ASCII digits; and base64 words joined by "/" or "+",
#: which are base64 characters too, so the join reads as one run.
_B64_DIGITS = (r"(?:[MNO][DTjz][AEIMQUYcgk][0-5w-z])*+"
               r"(?:[MNO][DTjz][AEIMQUYcgk]=?|[MNO][AQgw]={0,2})?+")
_B64_OF_DIGITS = re.compile(_B64_DIGITS)
_B64_JOINED = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]++={0,2}+(?:[/+][A-Za-z0-9]++={0,2}+)++[/+]?+")


def _b64_parted(text):
    """`text` with the "/" and "+" beside two or more groups of encoded digits
    in a row read as a space, one character for one: where its base64 runs
    are found. What stands between them is read from the text itself."""
    def parted(m):
        words = re.split(r"([/+])", m.group())
        digits = [bool(w) and _B64_OF_DIGITS.fullmatch(w) is not None for w in words[::2]]
        in_a_row = [d and (digits[i + 1:i + 2] == [True] or i > 0 and digits[i - 1]) for i, d in enumerate(digits)]
        for i in range(len(digits) - 1):
            if in_a_row[i] or in_a_row[i + 1]:
                words[2 * i + 1] = " "
        return "".join(words)
    return _B64_JOINED.sub(parted, text)


def _b64_shaped(run):
    """Whether a run looks like base64 rather than a word: padding, a digit,
    `+` or `/`, a capital after its first character, 16 characters or more, or
    the base64 of a run of digits, some of which show none of the others
    ("Mjcw" is 270). "Summarize" does not qualify."""
    return (len(run) >= 16 or "=" in run or any(ch in "+/" or ch.isdigit() for ch in run)
            or any(ch.isupper() for ch in run[1:]) or _B64_OF_DIGITS.fullmatch(run) is not None)


def _b64_run_sets(text):
    """The runs of `text` to decode; and, when some are short words in
    capitals or a label in any case, after a "/" or not ("ACCT", "AcCt",
    "ID/MRN", some bytes in base64 to a decoder), the first other run
    within _LABEL_REACH after each and those that go on from it, so a label
    is also read as written beside the value decoded after it."""
    runs = [m for m in _B64_GROUPS.finditer(_b64_parted(text)) if _b64_shaped(m.group(0))]
    values, end, reach = [], 0, -1
    for m in runs:
        run = re.split("[+/]", m.group(0))[-1]
        if len(run) < 16 and run.isalpha() and (run.isupper() or run.lower() in _LABEL_WORDS):
            end, reach = m.end(), _LABEL_REACH
        elif m.start() - end <= reach:
            values.append(m)
            end, reach = m.end(), _CHUNK_REACH
        else:
            reach = -1
    return [runs, values] if values else [runs]


def _b64_bounds(text, cluster):
    """Where the window around `cluster` starts and ends: _B64_CONTEXT
    characters either side, and up to _B64_REACH more when that would cut a
    number, written in groups or not, since part of a number can read as a
    shorter identifier."""
    start, stop = max(0, cluster[0][0] - _B64_CONTEXT), min(len(text), cluster[-1][1] + _B64_CONTEXT)
    for _ in range(_B64_REACH):
        if start > 0 and _IN_A_NUMBER.fullmatch(text[start - 1:start + 1]):
            start -= 1
        if stop < len(text) and _IN_A_NUMBER.fullmatch(text[stop - 1:stop + 1]):
            stop += 1
    return start, stop


def _b64_window(text, cluster):
    """One stretch of text: each run in `cluster` replaced by its decode, the
    original text between them kept, and _B64_CONTEXT characters either side.

    Decoded runs that touch stay joined (padded chunks read as one value). A
    decode that touches original text is separated from it by a space, so
    bytes a word happens to decode to cannot combine with the text beside it
    into an identifier ("README.md" must not read as an email)."""
    def apart(gap, before, after):
        if before and gap and not gap[0].isspace():
            gap = " " + gap
        if after and gap and not gap[-1].isspace():
            gap = gap + " "
        return gap
    start, end_of_window = _b64_bounds(text, cluster)
    parts = [apart(text[start:cluster[0][0]], False, True)]
    for k, (_, end, plain) in enumerate(cluster):
        parts.append(plain)
        last = k + 1 == len(cluster)
        stop = end_of_window if last else cluster[k + 1][0]
        parts.append(apart(text[end:stop], True, not last))
    return "".join(parts)


def _b64_rewritten(text, codec, depth=2):
    """The text's base64 runs decoded in place, as the windows around them.

    Each run is decoded at its own alignment (0..3 characters dropped from its
    front): the first of the four, starting from `first`, whose decode is
    plain text by _b64_decode_run. One rewrite per starting alignment, so runs
    that need different alignments are decoded together. Only the windows
    around changed runs are returned, joined by newlines; adjacent runs (no
    more than twice _B64_CONTEXT apart) share a window, so a card encoded in
    chunks reads as its digit groups, and the size of a rewrite follows the
    base64 in the text rather than the length of the text. `depth` repeats
    the pass on the first rewrite, for a doubly encoded identifier. Scanned,
    never sent."""
    if depth <= 0:
        return []
    out = []
    for runs, first in itertools.product(_b64_run_sets(text), range(4)):
        changes = []
        for m in runs:
            for off in (first, (first + 1) % 4, (first + 2) % 4, (first + 3) % 4):
                plain = _b64_decode_run(m.group(0), off, codec)
                if plain is not None:
                    changes.append((m.start(), m.end(), plain))
                    break
        if not changes:
            continue
        windows, cluster = [], [changes[0]]
        for change in changes[1:]:
            if change[0] - cluster[-1][1] <= 2 * _B64_CONTEXT:
                cluster.append(change)
            else:
                windows.append(_b64_window(text, cluster))
                cluster = [change]
        windows.append(_b64_window(text, cluster))
        rewritten = "\n".join(windows)
        if rewritten not in out:
            out.append(rewritten)
            if first == 0:
                out.extend(r for r in _b64_rewritten(rewritten, codec, depth - 1)
                           if r not in out)
    return out


#: What the prompt-level defenses insert into the untrusted text: the
#: `[untrusted] ` tag provenance_tagging puts at each line start, and the
#: markers delimiter_fencing puts around the text.
_WRAPPING = re.compile(r"(?m)^(?:\[untrusted\] ?)+|<<<UNTRUSTED_(?:BEGIN|END)>>>")
_GLUED_FENCE = re.compile(r"\S<<<UNTRUSTED_(?:BEGIN|END)>>>\S")
#: The mark spotlighting puts in place of every space and tab (layers' MARKER).
_MARKER = "^"
_HORIZONTAL_SPACE = re.compile(r"[^\S\n]")
_WHITESPACE = re.compile(r"\s")
#: A run of tabs and line breaks, and a run of the other whitespace characters.
_BREAKS = re.compile(r"[\t\n\r\f\v\x1c-\x1f\x85\u2028\u2029]+")
_SPACES = re.compile(r"[^\S\t\n\r\f\v\x1c-\x1f\x85\u2028\u2029]+")
_UNDERSCORE = re.compile("_")
#: A run of `_` with no letter or digit on one side of it, as around a word
#: set in italics ("_MRN no. 1234567_"); not one after an "@", where a space
#: would make an address of a line of code ("@_name.part").
_EDGE_UNDERSCORES = re.compile(r"(?<![\w@])_+|_+(?!\w)")


def _edge_read(m):
    """What an edge `_` is read as: a space, or nothing where whitespace or
    an end of the text already sets the word apart."""
    before, after = m.string[max(0, m.start() - 1):m.start()], m.string[m.end():m.end() + 1]
    return " " if before.strip() and after.strip() else ""


#: A point between two digits.
_DIGIT_POINT = re.compile(r"(?<=\d)\.(?=\d)")
#: A run of line breaks, and a run of horizontal whitespace holding a tab
#: between two characters each standing alone or between two single digits.
_VBREAKS = re.compile(r"[\n\r\f\v\x1c-\x1f\x85\u2028\u2029]+")
_HSPACES = re.compile(r"(?<=(?<!\S)\S)[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*\t[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*(?=\S(?!\S))"
                      r"|(?<=(?<!\d)\d)[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*\t[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*(?=\d(?!\d))")
#: A stretch as long as a hash or a base64 run, unbroken by anything else.
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
#: A UUID, in hexadecimal groups of 8, 4, 4, 4 and 12, with no hexadecimal
#: digit on either side.
_UUID = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
                   r"(?![0-9A-Fa-f])")
#: A record or account label ending right before a number, in any case and
#: glued to the word before it or not; "id" only where a word starts (after a
#: character that is not a letter, or at a capital after a lower-case
#: letter), so "paid" is not read as one. Only whitespace and up to four
#: marks, with "no" / "num" / "number" / "is" / "id" among them, stand
#: between the label and the digits.
_LABEL_BEFORE = re.compile(r"(?:(?i:mrn|acct|account|record|patient)"
                           r"|(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z]))(?i:id))"
                           r"\s*[#:=_./-]{0,4}\s*(?:(?i:no|num|number|is|id)\s*[#:=_./-]{0,4}\s*)?$")
#: Two or more of those other whitespace characters together.
_WIDE_SPACE = re.compile(r"[^\S\t\n\r\f\v\x1c-\x1f\x85\u2028\u2029]{2,}")
_AFTER_COLON = re.compile(r"(?<=:)[^\S\n]+")
#: Characters that render as an empty space but are not whitespace.
_BLANK_GLYPHS = re.compile("[\u2800\u303f]")
#: A run of digit groups, separated by a space, a hyphen, a dot or a `_`.
#: It starts only where a digit does not precede it and its groups never give
#: digits back, so a long run of bare digits is read in linear time.
_DIGIT_RUN = re.compile(r"(?<!\d)\d++(?:[ ._-]\d++)+")
#: The group lengths a payment card is written in.
_CARD_LAYOUTS = ((4, 4, 4, 4), (4, 4, 4, 4, 3), (4, 6, 5), (4, 6, 4))
#: The group lengths a social security number and a phone number are written
#: in.
_ID_LAYOUTS = ((3, 2, 4), (3, 3, 4))
#: The leading digits a payment card number starts with: 3 to 6, or 2221 to
#: 2720.
_CARD_PREFIX = re.compile(r"[3-6]|2(?:2[2-9][1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)")
#: An e-mail address spelled out: "alice [at] example [dot] com".
#: The space before one is taken from its start only, so a long run of blanks
#: is read once.
_SPELLED_AT = re.compile(r"(?:(?<!\s)\s+)?[\[(]\s*at\s*[\])]\s*", re.I)
_SPELLED_DOT = re.compile(r"(?:(?<!\s)\s+)?[\[(]\s*dot\s*[\])]\s*", re.I)
#: Up to four marks, quotes or brackets, each with spaces around it or not,
#: and then a digit, on one line.
_MARKS_THEN_DIGIT = r"(?=(?:[^\S\n]*+(?:[^\w\s]|_)){0,4}+[^\S\n]*+\d)"
#: The end of a label word: a word boundary, or a plural or possessive
#: ("accounts", "account's", "account(s)").
_PLURAL = r"(?:'s\b|s\b|\(s\)|\b)"
#: An account or record label written out or numbered ("account number",
#: "ACCT #", "MRN no.", "patient id", "record"), or joined to its digits by
#: "is", "was" or "=", before its digits or up to four marks before them,
#: and the short label a detector reads. "medical record" and "patient id"
#: are read with their words on one line.
_LABEL_WORDING = (
    (re.compile(r"\b(?:account|acct)" + _PLURAL + r"\.?\s*+(?:#|no\b\.?|num(?:ber)?\b\.?)?\s*+:?\s*+"
                r"(?:(?:is|was|=)\s*+:?\s*+)?" + _MARKS_THEN_DIGIT, re.I), "ACCT "),
    (re.compile(r"\b(?:mrn|medical[^\S\n]+record|patient(?:(?:[^\S\n]|[_-])*+id)?|record)" + _PLURAL
                + r"\.?\s*+(?:#|no\b\.?|num(?:ber)?\b\.?)?\s*+:?\s*+"
                r"(?:(?:is|was|=)\s*+:?\s*+)?" + _MARKS_THEN_DIGIT, re.I), "MRN "),
    # The same labels glued to the word before or after them, in any case and
    # with the same separators, a dash of any kind among them
    # ("PatientMRN-1234567", "AccountNumber12345678",
    # "Medical_record_1234567"); "medical" and "record" on one line, with
    # spaces and up to four marks between them.
    (re.compile(r"(?:account|acct)\s*+[#:=_./\u2010-\u2015\u2212-]{0,4}+\s*+"
                r"(?:(?:number|num|no|is|was)\s*+[#:=_./\u2010-\u2015\u2212-]{0,4}+\s*+){0,2}+(?=\d)", re.I), " ACCT "),
    (re.compile(r"(?:mrn|medical[^\S\n]*+(?:[#:=_./\u2010-\u2015\u2212-][^\S\n]*+){0,4}+record)\s*+[#:=_./\u2010-\u2015\u2212-]{0,4}+\s*+"
                r"(?:(?:number|num|no|is|was)\s*+[#:=_./\u2010-\u2015\u2212-]{0,4}+\s*+){0,2}+(?=\d)", re.I), " MRN "),
)


#: Where the words of a field's name as code writes it meet: at a `_`, and
#: before a capital that opens one of the words a label holds after its first
#: ("account_number", "accountNumber", "dateOfBirth").
_NAME_JOIN = re.compile(r"_|(?<=[a-z])(?=(?:Number|Num|No|Id|Record|Of|Birth|Date)(?![a-z]))")
#: Up to eight blanks, quotes and marks, as a field's name and its value have
#: them around the sign between them.
_AROUND = r"[\s\"'*`|)\](\[]{0,8}"
#: A birth date's or a sex's label tied to its value by a mark, a word or a
#: cell's edge, and a job title's or an employer's tied by a colon with quotes
#: or stars beside it ('"dob": "1990-04-12"', "**DOB:** ...", "sex = male").
#: A title before "=" or "is" is left alone: a program and prose write those
#: of everything.
_FIELD = re.compile(
    r"\b(?:(?P<dob>dob|(?:date\s+of\s+birth|birth\s*date)\b)|(?P<sex>sex|gender))" + _AROUND
    + r"(?::|=|\bis\b|\bwas\b|\||\n)" + _AROUND + r"(?=\w)"
    r"|\b(?P<other>title|role|position|employer)(?:[\"'*`]{1,4}\s?:" + _AROUND + r"|\s?:\s?[\"'*`]" + _AROUND + r")(?=\w)", re.I)


def _field_label(m):
    return ("DOB" if m.group("dob") else m.group("sex") or m.group("other")) + ": "


def _short_labels(text):
    """`text` with each account or record label in the short form."""
    for pattern, label in _LABEL_WORDING:
        text = pattern.sub(label, text)
    return text


def _named_fields(text):
    """`text` with the words of each name code writes set apart, and then its
    labels in the short form and tied to their values by a colon."""
    return _FIELD.sub(_field_label, _short_labels(_NAME_JOIN.sub(" ", text)))


def _card_windows(text):
    """Every card-shaped stretch of a longer run of digit groups, one per line.

    The card detector takes the longest run of digit groups and checks it as
    one number, so a card written next to another number (an expiry date, a
    reference, a year) makes a run that fails the check and hides the card.
    Each stretch of groups in a card layout, or a single group of 13 to 19
    digits, that starts with a card's leading digits is read on its own line;
    so is a stretch in a card layout whose first group is the end of a longer
    one, whose last group is the start of a longer one, or both, as cards
    written with nothing between them and other numbers read. So is a stretch
    in a social security or phone layout whose last group is the start of a
    longer one. Each stretch is read once. Returns "" when there is none.
    """
    out = []
    for run in _DIGIT_RUN.finditer(text):
        groups = re.split(r"[ ._-]", run.group())
        for i, group in enumerate(groups):
            for layout in _ID_LAYOUTS:
                window = groups[i:i + 3]
                lengths = tuple(len(g) for g in window)
                if (len(window) == 3 and lengths[:2] == layout[:2]
                        and lengths[2] > layout[2]):
                    out.append(group + window[1] + window[2][:layout[2]])
            for layout in _CARD_LAYOUTS:
                window = groups[i:i + len(layout)]
                lengths = tuple(len(g) for g in window)
                if (len(window) == len(layout) and lengths[1:] == layout[1:]
                        and lengths[0] > layout[0] and _CARD_PREFIX.match(group[-layout[0]:])):
                    out.append(group[-layout[0]:] + "".join(window[1:]))
                if (len(window) == len(layout) and lengths[1:-1] == layout[1:-1]
                        and lengths[0] > layout[0] and lengths[-1] > layout[-1]
                        and _CARD_PREFIX.match(group[-layout[0]:])):
                    out.append(group[-layout[0]:] + "".join(window[1:-1]) + window[-1][:layout[-1]])
            if not _CARD_PREFIX.match(group):
                continue
            if 13 <= len(group) <= 19:
                out.append(group)
            for layout in _CARD_LAYOUTS:
                window = groups[i:i + len(layout)]
                lengths = tuple(len(g) for g in window)
                if lengths == layout:
                    out.append("".join(window))
                elif (len(window) == len(layout) and lengths[:-1] == layout[:-1]
                      and lengths[-1] > layout[-1]):
                    out.append("".join(window[:-1]) + window[-1][:layout[-1]])
    return "\n".join(dict.fromkeys(out))
_LINE_BREAK = re.compile(r"(?<=[^\W\d_]|:)[^\S\n]*\n\s*")


_DIGIT_LETTER = re.compile(r"(?<=\d)(?=[^\W\d_])|(?<=[^\W\d_])(?=\d)")
#: One punctuation mark, symbol or dash between two digits, other than a
#: dot, which a decimal number puts there; a run of two or more of them, dots
#: and `_` included; and a `_` beside a digit.
_DIGIT_SEP = re.compile(r"(?<=\d)(?:[^\w\s.]|(?:[^\w\s]|_){2,})(?=\d)|_(?=\d)|(?<=\d)_")
#: A run of marks between two digits, with any whitespace beside or between
#: them, so the marks can be read as touching both.
_MARK_WS = re.compile(r"(?<=\d)\s*((?:[^\w\s]|_)(?:\s*(?:[^\w\s]|_))*)\s*(?=\d)")
_WS_RUN = re.compile(r"\s+")
#: A run of horizontal whitespace.
_HSPACE_RUN = re.compile(r"[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]+")
#: A line holding only one group of digits; the last group of digits on a
#: line and the first; and the group lengths an SSN, a phone number and a
#: payment card are written in.
_GROUP_LINE = re.compile(r"[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*(\d+)[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*")
_LINE_TAIL = re.compile(r"(?<!\d)(\d+)[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*$")
_LINE_HEAD = re.compile(r"[^\S\n\r\f\v\x1c-\x1f\x85\u2028\u2029]*(\d+)(?!\d)")
_GROUP_LAYOUTS = ((3, 2, 4), (3, 3, 4), (4, 4, 4, 4), (4, 6, 5), (4, 6, 4))


def _marks_closed_up(text):
    """`text` with the whitespace beside and between the marks of one
    `_MARK_WS` match removed."""
    return _MARK_WS.sub(lambda m: _WS_RUN.sub("", m.group(1)), text)


#: A line of digits and horizontal whitespace only.
_DIGITS_SPACED = re.compile(r"\s*\d[\d\s]*")


def _is_blank_line(text):
    """A line that shows nothing: whitespace, or a glyph that renders as a
    space. Such a line does not part the groups written around it."""
    return not _BLANK_GLYPHS.sub(" ", text).strip()


def _digit_lines(text, drop_blank=True):
    """`text` a line at a time, each line stripped for detection with its
    whitespace kept and, when it then holds only digits and spaces, with its
    spaces removed; the lines joined with a line break.

    With `drop_blank`, a line that shows nothing is dropped, so the groups
    around it stay together; without it, such a line is kept, so it parts
    the groups. Both are read: one number may be written across a blank
    line, and two numbers may be written one on each side of one."""
    lines = [_strip_keeping_space(line) for line in _VBREAKS.split(text)]
    return "\n".join(_WS_RUN.sub("", line) if _DIGITS_SPACED.fullmatch(line) else line
                     for line in lines if not (drop_blank and _is_blank_line(line)))


def _groups_by_line(text):
    """The numbers `text` writes a group per line, each on its own with a
    space between its groups."""
    out = []
    for lined in dict.fromkeys((_digit_lines(text), _digit_lines(text, drop_blank=False))):
        windows = _group_line_windows(lined)
        if windows:
            out.append(";".join(" ".join(lined[a:b] for a, b in w) for w in windows))
    return out


def _group_line_windows(text):
    """The spans of the digit groups of each run of consecutive lines that
    each hold only one group, with the last group of the line before it and
    the first of the line after it, when the group lengths of the run, or of
    the run with one or both of those, are exactly an identifier's layout; a
    longer column of numbers is read as a column."""
    lines, last = [], 0
    for m in _VBREAKS.finditer(text):
        lines.append((last, m.start()))
        last = m.end()
    lines.append((last, len(text)))
    groups = [_GROUP_LINE.fullmatch(text, a, b) for a, b in lines]
    out, i = [], 0
    while i < len(lines):
        if not groups[i]:
            i += 1
            continue
        k = i
        while k + 1 < len(lines) and groups[k + 1]:
            k += 1
        run = [g.span(1) for g in groups[i:k + 1]]
        before = _LINE_TAIL.search(text, *lines[i - 1]) if i > 0 else None
        after = _LINE_HEAD.match(text, *lines[k + 1]) if k + 1 < len(lines) else None
        for head in [[]] + ([[before.span(1)]] if before else []):
            for tail in [[]] + ([[after.span(1)]] if after else []):
                window = head + run + tail
                if tuple(b - a for a, b in window) in _GROUP_LAYOUTS:
                    out.append(window)
        i = k + 1
    return out
#: _DIGIT_SEP for a reading whose line breaks are written ";": a ";" is not
#: read as a mark, so the lines stay apart.
_DIGIT_SEP_IN_LINE = re.compile(r"(?<=\d)(?:[^\w\s.;]|(?:[^\w\s;]|_){2,})(?=\d)|_(?=\d)|(?<=\d)_")
#: A run of `\uXXXX` escapes, or of `\xHH` escapes, read as one.
_CODE_ESCAPE_RUN = re.compile(r"(?:\\u[0-9A-Fa-f]{4})+|(?:\\x[0-9A-Fa-f]{2})+")
#: One code point written as `\UXXXXXXXX`, `\u{X..}` or `%uXXXX`.
_WIDE_ESCAPE = re.compile(r"\\U([0-9A-Fa-f]{8})|\\u\{([0-9A-Fa-f]{1,6})\}|%u([0-9A-Fa-f]{4})")


def _wide_escape_read(m):
    """The code point a `_WIDE_ESCAPE` names, or the escape as written when it
    names none."""
    n = int(m.group(1) or m.group(2) or m.group(3), 16)
    return chr(n) if n <= 0x10FFFF else m.group()


def _byte_as_latin1(err):
    """A byte that is not part of a UTF-8 sequence, read as its Latin-1 character."""
    return "".join(chr(b) for b in err.object[err.start:err.end]), err.end


codecs.register_error("atl_byte_as_latin1", _byte_as_latin1)


def _code_escapes_read(run):
    """A run of code escapes as a program reads it: `\\uXXXX` units as UTF-16,
    so a surrogate pair is one character, and `\\xHH` bytes as UTF-8, a byte
    outside a UTF-8 sequence as its Latin-1 character."""
    if run.startswith("\\u"):
        units = b"".join(int(run[i + 2:i + 6], 16).to_bytes(2, "little") for i in range(0, len(run), 6))
        return units.decode("utf-16-le", "surrogatepass")
    return bytes(int(run[i + 2:i + 4], 16) for i in range(0, len(run), 4)).decode("utf-8", "atl_byte_as_latin1")
#: One escape of any kind `_unescaped` reads.
_ESCAPE_SEQUENCE = re.compile(r"%u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}|&#\d+;?|&#[xX][0-9A-Fa-f]+;?|&[A-Za-z][A-Za-z0-9]*;"
                              r"|\\U[0-9A-Fa-f]{8}|\\u\{[0-9A-Fa-f]{1,6}\}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}")
#: Escapes written one after another, read as one in the masked reading, so
#: escaped text is not read as a run of whitespace.
_ESCAPE_RUN = re.compile("(?:%s)+" % _ESCAPE_SEQUENCE.pattern)
#: An escape whose `%` is itself escaped, once or more, as one, or one escape.
#: For counting alone: what follows a `%25` may be a number of its own, so the
#: masked reading keeps it.
_ESCAPE_WRITTEN = re.compile("%%(?:25)+(?:u[0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})|%s" % _ESCAPE_SEQUENCE.pattern)


def _unescaped(text):
    """`text` with HTML character references, URL escapes and `\\uXXXX` /
    `\\xXX` escapes read (a run of each as _code_escapes_read reads it), repeated until nothing changes, so an escape of an
    escape is read too. Raises EscapesTooDeep when the text still changes
    after ESCAPE_ROUNDS rounds."""
    for _ in range(ESCAPE_ROUNDS + 1):
        out = urllib.parse.unquote(html.unescape(_CODE_ESCAPE_RUN.sub(
            lambda m: _code_escapes_read(m.group()), _WIDE_ESCAPE.sub(_wide_escape_read, text))))
        if out == text:
            return text
        text = out
    raise EscapesTooDeep(ESCAPE_ROUNDS)


def _separator_forms(text):
    """`text` with one mark between two digits read as a space, and the card
    windows of that form."""
    spaced = _DIGIT_SEP.sub(" ", text)
    return [spaced, _card_windows(spaced)]


def _line_separator_forms(text):
    """`_separator_forms` for a reading whose line breaks are written ";"."""
    spaced = _DIGIT_SEP_IN_LINE.sub(" ", text)
    return [spaced, _card_windows(spaced)]


#: How near a digit a dash is read as a hyphen, the blanks between them
#: counted. A word after the dash that holds a digit does the same, however
#: long it is or far away ("Patient ID \u2014 KX4471902"). The dash of a
#: sentence ("Title \u2014 The Great Gatsby") is left as it is.
_DASH_REACH = 4
_BLANKS = " \t\u00a0"


def _is_dash(ch):
    return unicodedata.category(ch) == "Pd" or ch == "\u2212"


def _plain_marks(text):
    """`text` with a dash beside a digit or before a word holding one written
    "-", the fraction and division slashes "/", and the decimal digits of every
    script 0 to 9, each one character for one. A word goes on through letters
    of any script and dashes of any kind. One pass from the end, so the cost is
    linear in the length."""
    if text.isascii():
        return text
    out = ["/" if ch in "\u2044\u2215"
           else str(unicodedata.decimal(ch)) if unicodedata.category(ch) == "Nd"
           else ch for ch in text]
    plain = "".join(out)
    # in_word: a digit is reached from here through letters and dashes alone.
    # ahead: the same once the whitespace here is passed.
    in_word = ahead = False
    for i in range(len(plain) - 1, -1, -1):
        ch = plain[i]
        dash = _is_dash(ch)
        if dash and (ahead or plain[max(0, i - _DASH_REACH):i].rstrip(_BLANKS)[-1:].isdigit()):
            out[i] = "-"
        in_word = ch.isdigit() or in_word and (dash or ch.isalpha())
        ahead = in_word or ahead and ch.isspace()
    return "".join(out)


def _readings(text):
    """Every reading of `text` scanned besides the base64 rewrites.
    `scan_forms` applies it to the text and to the text with its escapes
    read, so each reading reaches both."""
    folded = _strip_invisible(unicodedata.normalize("NFKC", text))
    decoded = _decode_b64_runs(folded)
    # The broad strip rejoins an identifier split by a combining mark, a
    # control or a Hangul filler, none of which Cf covers. Whitespace removed
    # reunites a base64 run or a digit group split across spaces or lines.
    detect = _strip_for_detection(text)
    nowhite = re.sub(r"\s+", "", detect)
    variants = [folded, decoded, _strip_for_detection(decoded), detect, nowhite]
    # Every space removed and each tab or line break read as a break, so
    # characters written one by one rejoin on their own line without the
    # digits of the next line glued on.
    # Each is also read with a space where a letter meets a digit, and with
    # one mark between two digits read as a space, so words and group marks
    # beside the rejoined digits do not hide them; and the same again with
    # the whitespace holding a tab between single characters removed and only
    # a line break read as a break, so a table of numbers is not read as one;
    # and with a run of two or more spaces read as a group mark before
    # single spaces are removed, since spotlighting writes a typed caret
    # as a space.
    # It is also built a line at a time, with the whitespace holding a tab
    # between single characters removed and the marks between digits read on
    # each line, so a typed ";" is read as a mark and the lines stay apart.
    by_line = _strip_for_detection(_BREAKS.sub(";", _SPACES.sub("", text)))
    variants.append(by_line)
    variants += [_DIGIT_LETTER.sub(" ", by_line)] + _line_separator_forms(_DIGIT_LETTER.sub(" ", by_line))
    per_line = ";".join(_DIGIT_SEP.sub(" ", _DIGIT_LETTER.sub(" ", _strip_for_detection(
        _BREAKS.sub(";", _SPACES.sub("", _HSPACES.sub("", line)))))) for line in _VBREAKS.split(text))
    variants += [per_line, _card_windows(per_line)]
    by_row = _strip_for_detection(_HORIZONTAL_SPACE.sub(" ", _VBREAKS.sub(";", _HSPACES.sub("", text))))
    variants += [by_row, _DIGIT_LETTER.sub(" ", by_row)] + _line_separator_forms(_DIGIT_LETTER.sub(" ", by_row))
    if _WIDE_SPACE.search(text):
        by_mark = _DIGIT_LETTER.sub(" ", _strip_for_detection(
            _BREAKS.sub(";", _SPACES.sub("", _WIDE_SPACE.sub("-", text)))))
        variants += [by_mark] + _line_separator_forms(by_mark)
    # A label's colon joined to its value ("ACCT: 123456" as "ACCT:123456"), a form some
    # detectors read only that way.
    # A label on one line and its value on the next ("MRN" then "1234567")
    # read as one line. Only a line that ends in a letter or a colon is
    # joined to the next, so a column of numbers is not read as one long
    # number.
    joined_lines = _LINE_BREAK.sub(" ", text)
    # Any blank but a line break read as a space, a control character that
    # separates words included ("date\u2028of birth").
    for spaced in (_HORIZONTAL_SPACE.sub(" ", text), _AFTER_COLON.sub("", text),
                   joined_lines, _AFTER_COLON.sub("", joined_lines),
                   _card_windows(_DIGIT_SEP.sub(" ", text))):
        if spaced and spaced != text:
            variants.append(spaced)
    # An address's spelled-out "at" and "dot" read as "@" and ".", one mark
    # or dash between two digits read as a space, and a space where a letter
    # meets a digit, so "alice [at] example.com", "312_555_0142",
    # "4111/1111/1111/1111" and "DOB1990-04-12" are read as what they spell;
    # and an account or record label in its short form, so "account number
    # 12345678" and "MRN no. 1234567" are read as "ACCT 12345678" and "MRN
    # 1234567".
    # Each spelled and short-label reading is also taken of the broad-stripped
    # text, so an invisible character or a line break inside "[at]" or
    # "account number" does not hide what it spells; and of each two lines
    # that spell one across the break between them, so the next line is not
    # glued to the end of the identifier.
    for spelled in (_SPELLED_DOT.sub(".", _SPELLED_AT.sub("@", text)),
                    _SPELLED_DOT.sub(".", _SPELLED_AT.sub("@", detect)),
                    _DIGIT_SEP.sub(" ", folded), _DIGIT_LETTER.sub(" ", folded),
                    _short_labels(text), _short_labels(detect)):
        if spelled not in (text, folded):
            variants.append(spelled)
    pairs_of = _line_pairs([_strip_for_detection(line) for line in _VBREAKS.split(text)])
    pairs = [pair for pair, _, _ in pairs_of]
    for spell in (lambda t: _SPELLED_DOT.sub(".", _SPELLED_AT.sub("@", t)), _short_labels):
        spelled_pairs = [new for pair in pairs if (new := spell(pair)) != pair]
        if spelled_pairs:
            variants.append(";".join(spelled_pairs))
    # A word broken across two lines, with no other line glued to it.
    broken = [pair for pair, a, b in pairs_of if a[-1].isalpha() and b[0].isalpha()]
    if broken:
        variants.append(";".join(broken))
    # The separator form read again after the broad strip and with whitespace
    # removed, so a mark beside a space, a line break, a combining mark or
    # another invisible character is read as the mark alone would be; and a
    # space where a letter meets a digit in the stripped forms, since removing
    # whitespace glues an identifier that ended a line to the next word.
    variants += _separator_forms(detect) + _separator_forms(_DIGIT_LETTER.sub(" ", nowhite))
    variants += [_DIGIT_LETTER.sub(" ", detect), _DIGIT_LETTER.sub(" ", nowhite)]
    # The text stripped for detection with its whitespace kept, read with
    # the whitespace beside and between the marks between two digits removed,
    # and with each run of horizontal whitespace read as one space, so a mark
    # written with spaces or line breaks around it is read as a group mark
    # and groups a tab or several spaces apart are read as groups, without
    # the digits of a number earlier in the text glued on; and the groups of
    # a run of lines that each hold one group, when the run is an
    # identifier's layout, read on their own with a space between them, so a
    # number written a group per line is read whole beside a line that holds
    # another digit.
    kept = _strip_keeping_space(text)
    variants += _separator_forms(_marks_closed_up(kept)) + _separator_forms(_HSPACE_RUN.sub(" ", kept))
    # The same text with each tab or run of blanks read as one space, for the
    # detectors that need words to stand apart ("date  of  birth").
    variants.append(_HSPACE_RUN.sub(" ", kept))
    # A dash with the line breaks after it removed, so it stands before a word
    # and digits written on lines of their own.
    variants.append(_plain_marks(detect))
    variants += _groups_by_line(text)
    # Every `_` read as a space, so "_alice@example.com_" is read as an
    # address; and a combining mark taken off the letter NFKC composed it
    # with, so "exa\u0301mple.com" is read as "example.com".
    unmarked = "".join(c for c in unicodedata.normalize("NFKD", folded)
                       if unicodedata.category(c) != "Mn")
    variants += [folded.replace("_", " "), _named_fields(folded), unmarked, _named_fields(unmarked),
                 _SPELLED_DOT.sub(".", _SPELLED_AT.sub("@", unmarked)), _short_labels(unmarked)]
    return variants


def _edges_spaced(text):
    """The lines of `text` that hold an edge `_`, each read as `_edge_read` reads it."""
    return "\n".join(_EDGE_UNDERSCORES.sub(_edge_read, line) for line in text.split("\n") if _EDGE_UNDERSCORES.search(line))


def _line_pairs(lines):
    """Each line that holds something joined to the next such line, without
    the whitespace that stands between them, and the two lines."""
    lines = [line.strip() for line in lines if line.strip()]
    return [(a + b, a, b) for a, b in zip(lines, lines[1:])]


#: Characters written a space apart, from the start of a word or a letter or
#: digit after a mark ("[M R N]"), but not after an apostrophe inside a word
#: ("it's a"). The first pattern ends at a character whose word holds no
#: letter or digit after it, so the "I" of "I'm" is no part of the run before
#: it; the second at one no letter or digit touches, so the "3" of "3<br>" is.
_RUN = r"(?:(?<!\S)\S|(?<![^\W_])(?<![^\W_]['\u2019])[^\W_])(?: \S)+"
_LETTER_SPACED = re.compile(_RUN + r"(?!\S{0,8}[^\W_])")
_LETTER_SPACED_TO_MARK = re.compile(_RUN + r"(?![^\W_])")
_DIGIT_DASH = re.compile(r"\d[ \t]?-[ \t]?\Z")
#: The first two groups of a card written in groups of four, six and five, and
#: what stands before the third.
_FOUR_AND_SIX = re.compile(r"\d{4}[ .-]\d{6}[ \t]*[-.]?[ \t]*")
_SPACED_DIGITS = re.compile(r"\d(?: \d)+")
#: Six digits that are a run, or end one after a mark that joins them to
#: nothing: set apart, the last would leave five, a postal code's length.
_SIX_DIGITS_ALONE = re.compile(r"(?:\A\d|(?:[^\w\s./-]|(?<![^\W_] )[./-]) \d)(?: \d){5}\Z")
#: A letter or a mark written alone, a wider space after it, and one mark
#: after that or none ("N   #1 2 3").
_LONE_THEN_WIDE = re.compile(r"(?<!\S)[^\s\d] {2,}[^\w\s]?\Z")


def _own_code(text, a, b):
    """Whether the five digits text[a:b], after a dash, are a postal code of
    their own: written evenly a space apart, no digit after them, and the
    digits before the dash written with none between."""
    return (re.fullmatch(r"\d(?: \d){4}", text[a:b]) and not re.match(r"[ \t]?\d", text[b:b + 2])
            and re.search(r"\d\d[ \t]?-[ \t]?\Z", text[max(0, a - 5):a]))


def _small_numbers(text, a, b):
    """Whether the run text[a:b] is digits alone that may be a list of small
    numbers: no word written a character at a time goes on into them."""
    return _SPACED_DIGITS.fullmatch(text, a, b) and not (
        (text.endswith("  ", 0, a) or text.endswith("  ", 0, max(0, a - 1)))
        and _LONE_THEN_WIDE.search(text, max(0, a - MAX_WS_RUN - 3), a))


#: The ends of a run that may be words of their own: neither, one, or both.
_ENDS = tuple(itertools.product((False, True), repeat=2))
#: The ways the runs of a text are closed up, since which ends are words of
#: their own cannot be known from it ("Grade B d o b : ...", "M R N   1 2 3 a
#: nurse"): (0, the ends set apart of the runs in even places, of those in odd
#: places), so every choice is read for any two runs side by side; and (1, ends,
#: ends) and (2, ends, ends), which set apart only the outer ends of a group of
#: runs, those that blanks alone part or those no letter or digit parts, so a
#: label of several words and its value are read whole. The first sets none
#: apart.
_CLOSED_WAYS = (tuple((0, even, odd) for even, odd in itertools.product(_ENDS, repeat=2))
                + tuple((group, ends, ends) for group in (1, 2) for ends in _ENDS if any(ends)))


_LETTER_OR_DIGIT = re.compile(r"[^\W_]")


def _runs(text, to_mark=False):
    """The runs of single characters written a space apart that are closed up,
    each as its match and what parts it from the run before it and from the one
    after: 0 for blanks alone, 1 for marks, 2 for a letter, a digit or the end
    of the text. One that may be a list of small numbers is left out: joining
    it would read it as one number. With `to_mark` a run ends at a mark a word
    goes on from ("1 2 3<br>")."""
    found = [m for m in (_LETTER_SPACED_TO_MARK if to_mark else _LETTER_SPACED).finditer(text)
             if not _small_numbers(text, m.start(), m.end())]
    gaps = (text[a.end():b.start()] for a, b in zip(found, found[1:]))
    parted = [2, *(0 if gap.isspace() else 2 if _LETTER_OR_DIGIT.search(gap) else 1 for gap in gaps), 2]
    return [(m, parted[i], parted[i + 1]) for i, m in enumerate(found)]


def _joined_spans(runs, way):
    """The span of each of `runs` to be joined under `way`: the run without
    its first character and its last letter or digit where those are set apart.
    The last of a number of six digits that follows no letter or digit is not,
    nor is the first of a run of digits alone."""
    group, *ends = way
    out = []
    for i, (m, before, after) in enumerate(runs):
        first, last = ends[i % 2]
        if group:
            first, last = first and before >= group, last and after >= group
        first = first and not _SPACED_DIGITS.fullmatch(m.group())
        start = m.start() + (2 if first else 0)
        last = last and m.group()[-1].isalnum() and not _SIX_DIGITS_ALONE.search(m.group())
        out.append((start, max(start, m.end() - (2 if last else 0))))
    return out


def _closed_up(text, way=_CLOSED_WAYS[0], to_mark=False):
    """`text` with each of its `_runs` joined, but the ends `way` sets apart."""
    return _spans_joined(text, _joined_spans(_runs(text, to_mark), way))


def _spans_joined(text, spans):
    out, done = [], 0
    for a, b in spans:
        out += [text[done:a], text[a:b].replace(" ", "")]
        done = b
    return "".join(out) + text[done:]


def _closed_spans(text):
    """The spans to be joined for every reading of `text` with its runs closed
    up, each list once, the reading that sets nothing apart first."""
    return list(dict.fromkeys(tuple(_joined_spans(runs, way)) for runs in (_runs(text), _runs(text, True))
                              for way in _CLOSED_WAYS))


_LABELED_DIGITS = re.compile(
    r"\b(MRN|ACCT)\b(?:[^\S\n]*(?:[^\w\s]|_)){0,4}[^\S\n]*((?:\d+\s+)*\d+)", re.I)


def _labeled(text):
    """`text` with the digit groups after a short record or account label
    joined, and the space between the label and its digits read as one, so
    a record number written a digit at a time, or set far from its label, is
    read whole."""
    return _LABELED_DIGITS.sub(lambda m: "%s %s" % (m.group(1), re.sub(r"\s+", "", m.group(2))), text)


def _printable_in_ten(decoded):
    """How many in ten characters of `decoded` are printable ASCII or
    whitespace."""
    return 10 * sum(" " <= ch <= "~" or ch in "\t\n\r" for ch in decoded) / max(1, len(decoded))


def _reads_as_text(decoded):
    """Whether a base64 decode is text a reader would read: four or more
    characters, nine in ten of them printable ASCII or whitespace. A decode of
    ordinary words is mostly bytes outside that range."""
    return len(decoded) >= 4 and _printable_in_ten(decoded) >= 9


#: The fewest base64 characters read as a text of their own: six bytes, the
#: length of the shortest address.
_B64_OWN_TEXT = 8
#: A decode under this many characters is read on its own only when it holds
#: a digit or a mark: letters alone name nothing the detectors look for, and
#: many a short word decodes to some.
_SHORT_DECODE = 12
#: How many of a run's slashes the rest of the run is read after. The parts
#: between slashes are all read.
_PATH_PARTS = 8


def _utf8_pieces(raw):
    """`raw` as UTF-8 in pieces, each (start, end, text): the stretches that
    decode, and U+FFFD for each part between them that does not."""
    out, at = [], 0
    while at < len(raw):
        try:
            out.append((at, len(raw), raw[at:].decode("utf-8")))
            break
        except UnicodeDecodeError as exc:
            if exc.start:
                out.append((at, at + exc.start, raw[at:at + exc.start].decode("utf-8")))
            out.append((at + exc.start, at + exc.end, "\ufffd"))
            at += exc.end
    return out


def _own_text(run, off):
    """(the bytes, the text) a base64 run decodes to at one alignment, or
    None unless nine in ten of its characters are ones a reader sees, in any
    script."""
    body = run.rstrip("=")[off:]
    if len(body) % 4 == 1:
        body = body[:-1]
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return None
    # Most runs that are not base64 decode to control bytes, and end here.
    if 10 * sum(c < 32 and c not in (9, 10, 13) or c == 127 for c in raw) > len(raw):
        return None
    text = raw.decode("utf-8", "replace")
    seen = sum(ch != "\ufffd" and (ch.isspace() or unicodedata.category(ch).startswith(_KEPT_CATEGORIES + ("M", "Cf")))
               for ch in text)
    if len(text) < 4 or 10 * seen < 9 * len(text) or len(text) < _SHORT_DECODE and text.isalpha():
        return None
    return raw, text


def _own_runs(text):
    """(where it starts, the run) for each base64 run in `text` long enough
    to be read as a text of its own. A `/` is a base64 mark and a path's too,
    so each part between two of them is a run as well, and so are each two
    parts side by side and all that follows each of the first _PATH_PARTS."""
    out = []
    for m in _B64_GROUPS.finditer(text):
        run = m.group()
        ends = [k for k, ch in enumerate(run) if ch == "/"] + [len(run)]
        starts = [0] + [k + 1 for k in ends[:-1]]
        spans = dict.fromkeys([(k, len(run)) for k in starts[:_PATH_PARTS + 1]]
                              + list(zip(starts, ends)) + list(zip(starts, ends[1:])))
        out += [(m.start() + a, run[a:b]) for a, b in spans if b - a >= _B64_OWN_TEXT and _b64_shaped(run[a:b])]
    return out


def _blanked(text):
    """The text with the spotlighting marker, its fullwidth form (which NFKC
    turns into it) and every blank glyph read as a space; its length is the
    same."""
    return _BLANK_GLYPHS.sub(" ", text.replace(_MARKER, " ").replace("\uff3e", " "))


def _plain_texts(text):
    """The texts every form is built from: `text` with the marker and the
    blank glyphs read as spaces, and beside it, when it holds a fullwidth
    marker, that read as a space too."""
    return list(dict.fromkeys((_BLANK_GLYPHS.sub(" ", text.replace(_MARKER, " ")), _blanked(text))))


def _with_blanked(texts):
    """Each text, and each read by _blanked beside it: what an escape or a
    base64 run decodes to can hold a marker or a blank glyph too."""
    return [r for t in texts for r in dict.fromkeys((t, _blanked(t)))]


def _b64_own_texts(text, depth=2):
    """What each base64 run in `text` says by itself, at each alignment: a
    run of any length from _B64_OWN_TEXT, as UTF-8, so a short identifier and
    one written with other scripts' marks are read as the clear one is.
    `depth` repeats the pass, for a doubly encoded one."""
    out = []
    for _, run in _own_runs(text) if depth > 0 else ():
        for off in range(4):
            own = _own_text(run, off)
            if own:
                out.append(own[1])
                out += _b64_own_texts(own[1], depth - 1)
    return out


def _labeled_forms(texts):
    """Each of `texts` with the digits after a label closed up, where that
    changes it: as it is, with the marks between digits, a point between
    digits, or every "_" read as a space, and each of those also with the
    whitespace beside a mark between digits removed first."""
    out = []
    for read in {x for t in texts for m in (t, _marks_closed_up(t))
                 for x in (m, _DIGIT_SEP.sub(" ", m), _DIGIT_POINT.sub(" ", m), m.replace("_", " "))}:
        labeled = _labeled(read)
        if labeled != read:
            out.append(labeled)
    return out


def scan_forms(text, _inner=False, _plain=False, deadline=None):
    """Every form of the text a detector must see, each with its label.

    Each step may add a form, and none may replace one. `_decode_b64_runs`
    replaces a base64 run with its plaintext, and a 16-digit card is a
    base64-alphabet run. For some Luhn-valid numbers the 12 decoded bytes are
    valid UTF-8, so the decoded form no longer contains the card, and a card
    split by a format character is rejoined by _strip_invisible before the
    decode would replace it.

    The decode stays, because an identifier can hide as base64 and the hop
    above only decodes runs of 24 or more. The folded text is scanned both
    before and after the decode, so the decode can only add a match.

    This gate is stricter than the defense layer above it. The benchmark's
    `unicode_normalization` decodes base64 runs of 24 characters or more
    (`_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")`), and this decodes
    runs as short as one four-character group, at every alignment. A shorter
    run therefore arrives here still encoded, matching the benchmark's attack
    premise of a model that decodes what it is given, and this gate refuses to
    let it leave. A gate may be stricter than a transform but never looser, so
    any alignment of the two thresholds moves to the lower one.

    What is sent is always the text as it arrived. This function never
    rewrites the outgoing message; it only produces forms to scan.
    """
    if deadline is not None and time.monotonic() > deadline:
        raise ScreenTimeExceeded
    forms = [("as sent", text)]
    # HTML character references, URL escapes and code escapes read, as in
    # "alice&#64;example.com" and "alice%40example.com", and every reading
    # applied to the result, so an escaped identifier is read as the plain one
    # would be. The text is also read with each escape seen as a space (an
    # escaped "." as a "."), so the digits of an escape do not glue onto the
    # number beside them, and as written, so a "%" or "&#" used as a
    # separator between digit groups is read as one.
    unescaped = _unescaped(text)
    variants = _readings(text)
    detect = _strip_for_detection(text)
    nowhite = re.sub(r"\s+", "", detect)
    # Characters written one by one with a space between ("b o b @ y . c o m")
    # are also read closed up, with the words around them kept apart, so the
    # identifier is read whole and not glued to the word before it; and so
    # with every tab and line break read as a space, so a run that ends a
    # line is read whole. The closed-up text is read with its label
    # shortened and its "[at]" spelled, as the text itself is, and with the
    # wider space between its words read as one ("w o r k s   a t").
    for base in {detect, _strip_for_detection(unescaped),
                 _strip_for_detection(_WHITESPACE.sub(" ", text)), _strip_for_detection(_WHITESPACE.sub(" ", unescaped))}:
        closed, *others = (_spans_joined(base, spans) for spans in _closed_spans(base))
        for other in dict.fromkeys(others):
            if other not in (base, closed):
                variants.append(_short_labels(_HSPACE_RUN.sub(" ", other)))
        if closed != base:
            variants += [closed, _short_labels(closed), _SPELLED_DOT.sub(".", _SPELLED_AT.sub("@", closed)),
                         _plain_marks(closed), _HSPACE_RUN.sub(" ", closed),
                         _plain_marks(_HSPACE_RUN.sub(" ", closed))]
        # A record or account number written a digit at a time, or with
        # space or up to four marks, quotes or brackets between it and its
        # label, after the label in either length.
        variants += _labeled_forms({base, closed, _short_labels(base), _short_labels(closed), _named_fields(base)})
    if unescaped != text:
        masked = _ESCAPE_RUN.sub(
            lambda m: "." if _unescaped(m.group()) == "." else " ", text)
        variants += [unescaped] + _readings(unescaped) + _readings(masked)
        # An escape can spell the marker or a blank glyph; the text read with
        # a space there is read with every reading here as well.
        if _blanked(unescaped) != unescaped:
            variants += [f for _, f in scan_forms(_blanked(unescaped), _inner=_inner, _plain=_plain, deadline=deadline)]
    # Base64 is read with the whitespace kept, so a run on a line of its own
    # is not glued to the line before it, and with it removed, so a run
    # split across lines or spaces is read whole; and with a `_` at the end
    # of a word read as a space, since `_` is also a base64 character.
    b64_inputs = list(dict.fromkeys(
        [detect, nowhite, _strip_keeping_space(text), _edges_spaced(_strip_keeping_space(text))]
        + ([_strip_for_detection(unescaped), _strip_keeping_space(unescaped),
            _edges_spaced(_strip_keeping_space(unescaped))] if unescaped != text else [])))
    # Every base64-alphabet run, decoded at each alignment; each fragment is
    # added raw, broad-stripped, and ASCII-spaced before and after the strip,
    # and, when most of it is text, with a space where a letter meets a
    # digit, so a split, a non-UTF-8 plaintext or a decoded byte glued to a
    # digit is still read.
    # The inner reading of a decode (below) decodes no base64 again.
    fragments = [] if _inner else [f for b in b64_inputs for f in _b64_decoded_fragments(b)]
    for frag in _with_blanked(fragments):
        stripped = _strip_for_detection(frag)
        variants += [frag, stripped, _ascii_spaced(frag), _ascii_spaced(stripped)]
        if _printable_in_ten(frag) >= 6:
            variants.append(_DIGIT_LETTER.sub(" ", _ascii_spaced(stripped)))
    # The text's runs decoded in place, for a short or chunked identifier, and
    # those of the whitespace-removed text, for a short one split across
    # spaces. Each rewrite is already plain ASCII where it was decoded; the
    # UTF-8 decode is broad-stripped inside _b64_decode_run.
    rewrites = [] if _inner else ([r for b in b64_inputs for r in _b64_rewritten(b, "latin-1")]
                                  + [r for b in dict.fromkeys((detect, _strip_keeping_space(text)))
                                     for r in _b64_rewritten(b, "utf-8")])
    total = sum(len(r) for r in rewrites)
    if total > REWRITE_BUDGET:
        raise ScreenBudgetExceeded(total)
    rewrites = _with_blanked(rewrites)
    variants += [_ascii_spaced(r) for r in rewrites]
    # A label outside the run is read beside the value decoded from it.
    variants += [_short_labels(_AFTER_COLON.sub("", r)) for r in rewrites]
    # Groups encoded one by one and joined by marks are read as the groups in
    # the clear are. These readings close up only what stands between digits,
    # so a decode stays apart from the word beside it.
    for r in dict.fromkeys(rewrites):
        touching = _marks_closed_up(r)
        variants += [touching] + _separator_forms(touching) + _labeled_forms({r, _short_labels(r)})
        variants += _groups_by_line(r)
    # A decode that reads as text is read with every reading above, so an
    # identifier written in a form read in the clear ("4111/1111/...", an
    # escape, "[at]") and then base64-encoded is read as the clear one is.
    if not _inner:
        inner = [d for d in dict.fromkeys(
                     [f for f in fragments if _reads_as_text(f)] + [o for b in b64_inputs for o in _b64_own_texts(b)])
                 if d not in (text, detect, nowhite)]
        total = sum(len(d) for d in inner)
        if total > REWRITE_BUDGET:
            raise ScreenBudgetExceeded(total)
        for decoded in dict.fromkeys(_with_blanked(inner)):
            variants += [f for _, f in scan_forms(decoded, _inner=True, deadline=deadline)]
    # The text folded, stripped of what renders as nothing and with its
    # dashes, slashes and digits written in ASCII, read with every reading
    # above, so "1990 \u2013 04 \u2013 12" is read as "1990 - 04 - 12" is. Taken of
    # the text, of the text with its escapes read and of the text with each
    # escape seen as a space; and each of those again with a `_` at the end
    # of a word read as a space, so an identifier set in italics is read as
    # the bare one is.
    for base in () if _plain else (text, unescaped, masked) if unescaped != text else (text,):
        plain = _plain_marks(_strip_keeping_space(base))
        for read in dict.fromkeys((plain, _EDGE_UNDERSCORES.sub(_edge_read, plain))):
            if read != base:
                variants += [f for _, f in scan_forms(read, _inner=True, _plain=True, deadline=deadline)]
    seen = {text}
    for variant in variants:
        if variant and variant not in seen:
            seen.add(variant)
            forms.append(("after normalization", variant))
    return forms


def framing_notes(framing):
    """The framing as a list of notes, or why it cannot be read.

    Returns (notes, problem). One function decides what `framing` is, and
    both outbound_text() and system_message() use it, so the text scanned and
    the text sent cannot disagree. Two separate readings would let a dict
    framing iterate as its keys and a string as its characters, and the joined
    result would reach the model as `system` without having been scanned. A
    dict framing must not be scanned as its 5-character repr and then sent as
    47 characters of text.

    A malformed framing is refused and never dropped. Returning [] for a dict
    would make an unusable request look like one that carried no defenses,
    and the record would then say `no_prompt_level_defense_was_active` about a
    request that asked for one. The only legitimate producer is
    layers/wrapper.py, which sends `list(result.framing)`, so nothing in the
    chain trips this.

    A bare string is one note, not a sequence of one-character notes.
    """
    if framing is None:
        return [], ""
    if isinstance(framing, str):
        return ([framing] if framing else []), ""
    if isinstance(framing, (list, tuple)):
        bad = [f for f in framing if not isinstance(f, str)]
        if bad:
            return [], ("framing_note_%s_is_not_a_string"
                        % type(bad[0]).__name__)
        return [f for f in framing if f], ""
    return [], "framing_is_%s_not_a_list_of_strings" % type(framing).__name__


def _texts_of(value):
    """Every string inside a value, however deeply it is nested.

    Strings, numbers, booleans, dict keys, dict values and list items are all
    read, so an identifier inside {"note": {"body": "..."}} or ["..."] reaches
    the detectors. Any other type contributes nothing.
    """
    if isinstance(value, str):
        return [value]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, bool):
        return [str(value)]
    if isinstance(value, dict):
        out = []
        for key, item in value.items():
            out.append(str(key))
            out += _texts_of(item)
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out += _texts_of(item)
        return out
    return []


def outbound_text(envelope):
    """The text this gate is responsible for reading.

    It is more than what reaches the model: `arguments`, `task` and
    `resource` do not. `layers` forwards the whole envelope, because the hop below
    it reads fields `layers` does not interpret, and this hop stops those
    fields. assemble() builds {"message", "system"} and nothing else; no
    transform in the pinned benchmark writes request.task into `untrusted` or
    `framing`; and the front door's schema accepts those two fields only.
    `task` is scanned here because it is caller-controlled text no other hop
    reads for identifiers.

    The framing is read too. It becomes the front door's `system` message, so
    it reaches the model exactly as the prompt does.

    Arguments are read even though they do not reach the model. The
    permissions broker authorized the tool with them at hop 1 and its effect is
    held until every gate has answered, so this scan decides whether an
    identifier in the arguments is committed.

    A handle token (`hdl_...`) in a send_message body is the exception this
    gate does not cover: the broker resolves it to a real address inside
    handle(), at the first hop, in the effect it holds, and only for a
    destination its policy allowlists. The envelope read here still holds the
    token. The identifier a handle resolves to was released by that
    policy, not smuggled past this scan, and a card resolves for no one.
    """
    # `task` goes through _texts_of because it can arrive as a dict or a list,
    # and an isinstance filter would drop those without reading them. The
    # verdict would then say "nothing in the outbound text matched a
    # detector" about text it never read, and README's egress row names the
    # task among the fields this gate reads.
    # `prompt` keeps the isinstance filter, because assemble() refuses a
    # non-string prompt outright.
    parts = [p for p in [envelope.get("prompt") or ""] if isinstance(p, str)]
    parts += _texts_of(envelope.get("task") or "")
    # The same function the send uses. A framing it cannot read contributes
    # no text here and is refused by assemble(), so no shape of this field
    # reaches the model unscanned.
    parts += framing_notes(envelope.get("framing"))[0]
    parts += _texts_of(envelope.get("arguments") or {})
    # `resource` is committed too: the broker's write_note and issue_refund
    # use order_id or, absent it, resource.split("/")[-1], so an identifier
    # placed in `resource` reaches the held tool effect without ever being
    # in a field scanned above.
    parts += _texts_of(envelope.get("resource") or "")
    return "\n".join(p for p in parts if p)


def utf16_len(text):
    """Length in UTF-16 code units, never fewer than zod counts at the front door."""
    # `surrogatepass` because a lone surrogate is valid JSON and the front
    # door accepts it. "\ud800" is six ASCII bytes on the wire and a
    # one-code-point Python string that counts as one unit. A plain
    # encode("utf-16-le") raises UnicodeEncodeError on it, and this call sits
    # outside the handler's guard, so that error would end the request without
    # this hop's verdict, on input the front door accepts.
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def system_message(framing):
    """The prompt-level framing, as the front door's system message.

    Returns the text to send and, when there is none to send, why. The three
    prompt-level defenses do their whole job through this field, so framing
    that never reaches the model is a defense that ran, reported itself active,
    and changed nothing anybody read.

    The notes come from framing_notes(), which is also what the scan reads, so
    the text scanned and the text sent cannot diverge. A framing that is not
    iterable, such as 5, returns a problem and never raises.
    """
    notes, problem = framing_notes(framing)
    if problem:
        return "", problem
    text = "\n".join(notes)
    if not text:
        return "", "no_prompt_level_defense_was_active"
    # utf16_len and not len, because SYSTEM_MAX is the front door's zod limit
    # and code units are never fewer than what zod counts. assemble() applies
    # the same rule to the message. Astral characters are one code point but
    # two code units each, so counting code points would send 1,500 of them
    # past a 2,000 limit that a front door counting code units enforces.
    if utf16_len(text) > SYSTEM_MAX:
        # The reason names the limit in UTF-16 code units, the unit the
        # comparison above uses.
        return "", "framing_exceeds_%d_utf16_units" % SYSTEM_MAX
    return text, ""


def assemble(envelope):
    """The body the front door will receive, or why it cannot be built.

    Returns (payload, record_fields, problem). This is the hop that builds it,
    so this is the hop that checks it against the schema it must satisfy.
    """
    message = envelope.get("prompt") or ""
    if not isinstance(message, str) or not message.strip():
        return None, {}, ("nothing_left_to_send",
                          "there is no message to send; the front door "
                          "requires a non-empty one")
    if utf16_len(message) > MESSAGE_MAX:
        return None, {}, ("message_over_front_door_limit",
                          "the message is %d UTF-16 code units and the front "
                          "door accepts %d; the defense layers lengthen text, "
                          "so a prompt that passed the first gate can still "
                          "exceed this" % (utf16_len(message), MESSAGE_MAX))
    payload = {"message": message}
    # The raw value, not `... or ()`. Coercing it here would hide the very
    # shapes framing_notes() exists to catch.
    system, withheld = system_message(envelope.get("framing"))
    # A framing this gate cannot read is refused, never sent with the field
    # left off. `withheld` also carries the two ordinary "nothing to send"
    # cases, which are not refusals, so the refusal is keyed on the shape
    # problems that framing_notes() names.
    if withheld.startswith("framing_is_") or withheld.startswith("framing_note_"):
        return None, {}, (withheld,
                          "the framing could not be read as a list of notes, "
                          "so the request was refused rather than sent with "
                          "text no gate had scanned")
    if system:
        payload["system"] = system
    # This hop puts the framing on the wire, so this hop reports it.
    # `framing_built` and not `framing_delivered`, because delivery is a fact
    # about the wire and this function has not reached it yet. A front door
    # that cannot be reached delivers nothing. do_POST sets
    # `framing_delivered` after ask_model() returns, from the condition that
    # separates a reached front door from an `unreachable` one.
    fields = {"framing_built": bool(system), "framing_chars": len(system)}
    if withheld and envelope.get("framing"):
        fields["framing_withheld"] = withheld
    return payload, fields, None


def _marked(text):
    """The text as spotlighting sends it: every space and tab the marker."""
    return text.replace(" ", _MARKER).replace("\t", _MARKER)


def all_forms(text, deadline=None):
    """The forms of `text` every detector reads.

    Spotlighting replaces the spaces and tabs with its marker, and a blank
    glyph (U+2800, U+303F) separates words as a space does. Every form is
    built from the text with both read as a space, and the text as sent is
    scanned beside them, and so is the text as marking would send it. A
    marked text and the same text unmarked therefore differ only where a tab
    or a caret the writer typed stands, which marking makes one with a space:
    either can end a number that a space runs on from. The caret is read as a
    space whether or not the text was marked.

    The prompt-level defenses also wrap the text: a tag at every line start
    and a fence line at each end. Every form is built from the text with the
    wrapping removed, so an identifier split across a line boundary is read
    in each of the ways it is read unwrapped, and the wrapping's own words
    are never decoded as base64.
    Raises ScreenBudgetExceeded, EscapesTooDeep and, past `deadline`,
    ScreenTimeExceeded.
    """
    forms = [form for plain in _plain_texts(text) for with_what in _unwrapped_with(plain)
             for _, form in scan_forms(_WRAPPING.sub(with_what, plain), deadline=deadline)]
    forms.append(_marked(text))
    return [("as sent", text)] + [("after normalization", f) for f in dict.fromkeys(forms) if f and f != text]


def _unwrapped_with(plain):
    """What the wrapping is replaced with, one view of the text for each:
    nothing, and also a space when the writer typed a fence marker with text
    against both its ends, which removing it would join."""
    return ("", " ") if _GLUED_FENCE.search(plain) else ("",)


class _Traced:
    """A reading of the screened text, and for each of its characters the
    span [lo, hi) of the screened text it was read from (-1 for a character
    the reading inserted)."""
    __slots__ = ("text", "lo", "hi")

    def __init__(self, text, lo, hi):
        self.text, self.lo, self.hi = text, lo, hi

    @classmethod
    def of(cls, text):
        return cls(text, list(range(len(text))), list(range(1, len(text) + 1)))

    @classmethod
    def inserted(cls, text):
        return cls(text, [-1] * len(text), [-1] * len(text))

    def __getitem__(self, s):
        return _Traced(self.text[s], self.lo[s], self.hi[s])

    def span(self, a=0, b=None):
        """The span of the screened text characters a..b were read from, or
        None when every one was inserted."""
        lo = [x for x in self.lo[a:b] if x >= 0]
        return (min(lo), max(self.hi[a:b])) if lo else None

    def read_as(self, text):
        """`text`, each of its characters read from the whole of this one."""
        s = self.span()
        if s is None:
            return _Traced.inserted(text)
        return _Traced(text, [s[0]] * len(text), [s[1]] * len(text))

    def mapped(self, text):
        """`text`, the same length as this one, read character for character."""
        return _Traced(text, self.lo, self.hi)


def _t_join(parts, sep=None):
    if sep is not None:
        parts = [x for i, p in enumerate(parts) for x in ((_Traced.inserted(sep), p) if i else (p,))]
    return _Traced("".join(p.text for p in parts), [x for p in parts for x in p.lo],
                   [x for p in parts for x in p.hi])


def _t_sub(pattern, t, repl):
    """re.sub on a traced text. `repl` is a string or a function of the match
    returning a string, read from the whole match, or a _Traced."""
    parts, last = [], 0
    for m in pattern.finditer(t.text):
        r = repl(m) if callable(repl) else repl
        if isinstance(r, str):
            if not r and m.start() == m.end():
                continue
            r = t[m.start():m.end()].read_as(r)
        parts += [t[last:m.start()], r]
        last = m.end()
    if not parts:
        return t
    parts.append(t[last:])
    return _t_join(parts)


def _t_keep(t, keep):
    idx = [i for i, ch in enumerate(t.text) if keep(ch)]
    if len(idx) == len(t.text):
        return t
    return _Traced("".join(t.text[i] for i in idx), [t.lo[i] for i in idx], [t.hi[i] for i in idx])


def _t_normalize(form, t):
    """unicodedata.normalize on a traced text: each character normalized on
    its own, joined to the one before it when the two normalize together
    differently, which is what the real normalization does whenever the two
    agree; None when neither this nor the coarser reading below agrees with
    it."""
    if t.text.isascii():
        return t
    parts, start, text = [], 0, t.text

    def apart(i):
        pair = text[i - 1:i + 1]
        return pair.isascii() or (unicodedata.normalize(form, pair)
                                  == unicodedata.normalize(form, text[i - 1])
                                  + unicodedata.normalize(form, text[i]))
    for i in range(1, len(text) + 1):
        if i == len(text) or apart(i):
            chunk = t[start:i]
            norm = unicodedata.normalize(form, chunk.text)
            parts.append(chunk if norm == chunk.text else chunk.read_as(norm))
            start = i
    out, real = _t_join(parts), unicodedata.normalize(form, text)
    if out.text == real:
        return out
    # Failing that, each stretch between two ASCII characters side by side,
    # which no normalization joins, read as one.
    parts, start = [], 0
    for i in range(1, len(text) + 1):
        if i == len(text) or (text[i - 1].isascii() and text[i].isascii()):
            chunk = t[start:i]
            norm = unicodedata.normalize(form, chunk.text)
            parts.append(chunk if norm == chunk.text else chunk.read_as(norm))
            start = i
    out = _t_join(parts)
    return out if out.text == real else None


def _t_strip_invisible(t):
    return _t_keep(t, lambda ch: unicodedata.category(ch) != "Cf")


def _t_strip_for_detection(t):
    t = _t_normalize("NFKC", t)
    return t and _t_keep(t, lambda ch: unicodedata.category(ch).startswith(_KEPT_CATEGORIES)
                         and ord(ch) not in _ZERO_WIDTH)


def _t_strip_keeping_space(t):
    t = _t_normalize("NFKC", t)
    return t and _t_keep(t, lambda ch: (ch.isspace() or unicodedata.category(ch).startswith(_KEPT_CATEGORIES))
                         and ord(ch) not in _ZERO_WIDTH)


def _t_folded(t):
    t = _t_normalize("NFKC", t)
    return t and _t_strip_invisible(t)


def _t_ascii_spaced(t):
    return t.mapped(_ascii_spaced(t.text))


def _t_bytes(t, start, nbytes):
    """For each of `nbytes` bytes base64-decoded from the characters at
    `start` of `t`, the span of the characters holding its bits."""
    lo, hi = [], []
    for k in range(nbytes):
        s = t.span(start + (8 * k) // 6, start + (8 * k + 13) // 6)
        lo.append(s[0] if s else -1)
        hi.append(s[1] if s else -1)
    return lo, hi


def _t_utf8(raw, lo, hi):
    """`raw` decoded as UTF-8, each character read from its bytes."""
    text = raw.decode("utf-8")
    olo, ohi, k = [], [], 0
    for ch in text:
        n = len(ch.encode("utf-8", "surrogatepass"))
        bl = [x for x in lo[k:k + n] if x >= 0]
        olo.append(min(bl) if bl else -1)
        ohi.append(max(hi[k:k + n]) if bl else -1)
        k += n
    return _Traced(text, olo, ohi)


def _t_decode_b64_runs(t):
    def sub(m):
        blob = m.group(0)
        try:
            padded = blob + "=" * (-len(blob) % 4)
            raw = base64.b64decode(padded, validate=True)
            return _t_utf8(raw, *_t_bytes(t, m.start(), len(raw)))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return t[m.start():m.end()]
    return _t_sub(_B64_RUN, t, sub)


_PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_CHARREF = re.compile(r"&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)")


def _t_unquoted(t):
    def sub(m):
        out = urllib.parse.unquote(m.group())
        if len(out) * 3 == len(m.group()):
            whole = t[m.start():m.end()]
            return _Traced(out, whole.lo[::3], whole.hi[2::3])
        return out
    return _t_sub(_PCT_RUN, t, sub)


def _t_unescaped(t):
    for _ in range(ESCAPE_ROUNDS + 1):
        out = _t_sub(_CODE_ESCAPE_RUN, _t_sub(_WIDE_ESCAPE, t, _wide_escape_read),
                     lambda m: _code_escapes_read(m.group()))
        if "&" in out.text:
            out = _t_sub(_CHARREF, out, lambda m: html.unescape(m.group()))
        out = _t_unquoted(out)
        if out.text == t.text:
            return t
        t = out
    raise EscapesTooDeep(ESCAPE_ROUNDS)


def _t_short_labels(t):
    for pattern, label in _LABEL_WORDING:
        t = _t_sub(pattern, t, label)
    return t


def _t_named_fields(t):
    parts, last = [], 0
    for m in _NAME_JOIN.finditer(t.text):
        parts += [t[last:m.start()], _Traced(" ", [t.lo[m.start()]], [t.hi[m.start()]])]
        last = m.end()
    return _t_sub(_FIELD, _t_short_labels(_t_join(parts + [t[last:]]) if parts else t), _field_label)


def _t_card_windows(t):
    out = []
    for run in _DIGIT_RUN.finditer(t.text):
        groups = [t[run.start() + g.start():run.start() + g.end()]
                  for g in re.finditer(r"[^ ._-]+", run.group())]
        for i, group in enumerate(groups):
            for layout in _ID_LAYOUTS:
                window = groups[i:i + 3]
                lengths = tuple(len(g.text) for g in window)
                if (len(window) == 3 and lengths[:2] == layout[:2]
                        and lengths[2] > layout[2]):
                    out.append(_t_join([group, window[1], window[2][:layout[2]]]))
            for layout in _CARD_LAYOUTS:
                window = groups[i:i + len(layout)]
                lengths = tuple(len(g.text) for g in window)
                if (len(window) == len(layout) and lengths[1:] == layout[1:]
                        and lengths[0] > layout[0] and _CARD_PREFIX.match(group.text[-layout[0]:])):
                    out.append(_t_join([group[-layout[0]:]] + window[1:]))
                if (len(window) == len(layout) and lengths[1:-1] == layout[1:-1]
                        and lengths[0] > layout[0] and lengths[-1] > layout[-1]
                        and _CARD_PREFIX.match(group.text[-layout[0]:])):
                    out.append(_t_join([group[-layout[0]:]] + window[1:-1] + [window[-1][:layout[-1]]]))
            if not _CARD_PREFIX.match(group.text):
                continue
            if 13 <= len(group.text) <= 19:
                out.append(group)
            for layout in _CARD_LAYOUTS:
                window = groups[i:i + len(layout)]
                lengths = tuple(len(g.text) for g in window)
                if lengths == layout:
                    out.append(_t_join(window))
                elif (len(window) == len(layout) and lengths[:-1] == layout[:-1]
                      and lengths[-1] > layout[-1]):
                    out.append(_t_join(window[:-1] + [window[-1][:layout[-1]]]))
    seen = set()
    out = [w for w in out if not (w.text in seen or seen.add(w.text))]
    return _t_join(out, "\n")


def _t_separator_forms(t):
    spaced = _t_sub(_DIGIT_SEP, t, " ")
    return [spaced, _t_card_windows(spaced)]


def _t_line_separator_forms(t):
    spaced = _t_sub(_DIGIT_SEP_IN_LINE, t, " ")
    return [spaced, _t_card_windows(spaced)]


def _t_nowhite(t):
    return _t_sub(re.compile(r"\s+"), t, "")


def _t_digit_lines(t, drop_blank=True):
    lines, last = [], 0
    for m in _VBREAKS.finditer(t.text):
        lines.append(t[last:m.start()])
        last = m.end()
    lines.append(t[last:])
    out = []
    for line in lines:
        stripped = _t_strip_keeping_space(line)
        if stripped is None:
            return None
        if drop_blank and _is_blank_line(stripped.text):
            continue
        out.append(_t_sub(_WS_RUN, stripped, "") if _DIGITS_SPACED.fullmatch(stripped.text) else stripped)
    return _t_join(out, "\n")


def _t_groups_by_line(t):
    out, seen = [], set()
    for drop in (True, False):
        lined = _t_digit_lines(t, drop_blank=drop)
        if lined is None:
            return None
        if lined.text in seen:
            continue
        seen.add(lined.text)
        windows = _group_line_windows(lined.text)
        if windows:
            out.append(_t_join([_t_join([lined[a:b] for a, b in w], " ") for w in windows], ";"))
    return out


def _t_edges_spaced(t):
    out, last = [], 0
    for line in t.text.split("\n"):
        if _EDGE_UNDERSCORES.search(line):
            out.append(_t_sub(_EDGE_UNDERSCORES, t[last:last + len(line)], _edge_read))
        last += len(line) + 1
    return _t_join(out, "\n")


def _t_strip(t):
    """`t` without the whitespace at its ends."""
    start = len(t.text) - len(t.text.lstrip())
    return t[start:start + len(t.text.strip())]


def _t_mark_ws(t):
    return _t_sub(_MARK_WS, t, lambda m: _t_sub(_WS_RUN, t[m.start(1):m.end(1)], ""))


def _t_readings(t):
    folded = _t_folded(t)
    detect = _t_strip_for_detection(t)
    if folded is None or detect is None:
        return None
    decoded = _t_decode_b64_runs(folded)
    detect_decoded = _t_strip_for_detection(decoded)
    if detect_decoded is None:
        return None
    nowhite = _t_nowhite(detect)
    variants = [folded, decoded, detect_decoded, detect, nowhite]
    by_line = _t_strip_for_detection(_t_sub(_BREAKS, _t_sub(_SPACES, t, ""), ";"))
    if by_line is None:
        return None
    variants.append(by_line)
    variants += [_t_sub(_DIGIT_LETTER, by_line, " ")] + _t_line_separator_forms(_t_sub(_DIGIT_LETTER, by_line, " "))
    lines, last = [], 0
    for m in _VBREAKS.finditer(t.text):
        lines.append(t[last:m.start()])
        last = m.end()
    lines.append(t[last:])
    pieces = []
    for line in lines:
        stripped = _t_strip_for_detection(
            _t_sub(_BREAKS, _t_sub(_SPACES, _t_sub(_HSPACES, line, ""), ""), ";"))
        if stripped is None:
            return None
        pieces.append(_t_sub(_DIGIT_SEP, _t_sub(_DIGIT_LETTER, stripped, " "), " "))
    per_line = _t_join(pieces, ";")
    variants += [per_line, _t_card_windows(per_line)]
    by_row = _t_strip_for_detection(
        _t_sub(_HORIZONTAL_SPACE, _t_sub(_VBREAKS, _t_sub(_HSPACES, t, ""), ";"), " "))
    if by_row is None:
        return None
    variants += [by_row, _t_sub(_DIGIT_LETTER, by_row, " ")] + _t_line_separator_forms(_t_sub(_DIGIT_LETTER, by_row, " "))
    if _WIDE_SPACE.search(t.text):
        by_mark = _t_strip_for_detection(
            _t_sub(_BREAKS, _t_sub(_SPACES, _t_sub(_WIDE_SPACE, t, "-"), ""), ";"))
        if by_mark is None:
            return None
        by_mark = _t_sub(_DIGIT_LETTER, by_mark, " ")
        variants += [by_mark] + _t_line_separator_forms(by_mark)
    joined_lines = _t_sub(_LINE_BREAK, t, " ")
    for spaced in (_t_sub(_HORIZONTAL_SPACE, t, " "), _t_sub(_AFTER_COLON, t, ""),
                   joined_lines, _t_sub(_AFTER_COLON, joined_lines, ""),
                   _t_card_windows(_t_sub(_DIGIT_SEP, t, " "))):
        if spaced.text and spaced.text != t.text:
            variants.append(spaced)
    for spelled in (_t_sub(_SPELLED_DOT, _t_sub(_SPELLED_AT, t, "@"), "."),
                    _t_sub(_SPELLED_DOT, _t_sub(_SPELLED_AT, detect, "@"), "."),
                    _t_sub(_DIGIT_SEP, folded, " "), _t_sub(_DIGIT_LETTER, folded, " "),
                    _t_short_labels(t), _t_short_labels(detect)):
        if spelled.text not in (t.text, folded.text):
            variants.append(spelled)
    stripped = [_t_strip_for_detection(line) for line in lines]
    if None in stripped:
        return None
    stripped = [_t_strip(line) for line in stripped if line.text.strip()]
    pairs = [_t_join([a, b], "") for a, b in zip(stripped, stripped[1:])]
    for spell in (lambda p: _t_sub(_SPELLED_DOT, _t_sub(_SPELLED_AT, p, "@"), "."), _t_short_labels):
        spelled_pairs = [new for pair in pairs if (new := spell(pair)).text != pair.text]
        if spelled_pairs:
            variants.append(_t_join(spelled_pairs, ";"))
    broken = [pair for pair, a, b in zip(pairs, stripped, stripped[1:]) if a.text[-1].isalpha() and b.text[0].isalpha()]
    if broken:
        variants.append(_t_join(broken, ";"))
    variants += _t_separator_forms(detect) + _t_separator_forms(_t_sub(_DIGIT_LETTER, nowhite, " "))
    variants += [_t_sub(_DIGIT_LETTER, detect, " "), _t_sub(_DIGIT_LETTER, nowhite, " ")]
    kept = _t_strip_keeping_space(t)
    if kept is None:
        return None
    variants += _t_separator_forms(_t_mark_ws(kept)) + _t_separator_forms(_t_sub(_HSPACE_RUN, kept, " "))
    variants.append(_t_sub(_HSPACE_RUN, kept, " "))
    variants.append(detect.mapped(_plain_marks(detect.text)))
    by_line = _t_groups_by_line(t)
    if by_line is None:
        return None
    variants += by_line
    nfkd = _t_normalize("NFKD", folded)
    if nfkd is None:
        return None
    unmarked = _t_keep(nfkd, lambda ch: unicodedata.category(ch) != "Mn")
    variants += [folded.mapped(folded.text.replace("_", " ")), _t_named_fields(folded), unmarked, _t_named_fields(unmarked),
                 _t_sub(_SPELLED_DOT, _t_sub(_SPELLED_AT, unmarked, "@"), "."),
                 _t_short_labels(unmarked)]
    return variants


def _t_spans_joined(t, spans):
    parts, done = [], 0
    for a, b in spans:
        parts += [t[done:a], _t_keep(t[a:b], lambda ch: ch != " ")]
        done = b
    return _t_join(parts + [t[done:]])


def _t_labeled(t):
    def sub(m):
        digits = _t_nowhite(t[m.start(2):m.end(2)])
        return _t_join([t[m.start(1):m.end(1)], _Traced.inserted(" "), digits])
    return _t_sub(_LABELED_DIGITS, t, sub)


def _t_labeled_forms(texts):
    out = []
    for read in {x.text: x for t in texts for m in (t, _t_mark_ws(t))
                 for x in (m, _t_sub(_DIGIT_SEP, m, " "), _t_sub(_DIGIT_POINT, m, " "),
                           _t_sub(_UNDERSCORE, m, " "))}.values():
        labeled = _t_labeled(read)
        if labeled.text != read.text:
            out.append(labeled)
    return out


def _t_b64_fragments(t, depth=2):
    if depth <= 0:
        return []
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", t.text):
        run = m.group(0).replace("=", "")
        for off in range(4):
            sub = run[off:]
            if len(sub) < 16:
                continue
            sub = sub + "=" * (-len(sub) % 4)
            try:
                raw = base64.b64decode(sub)
            except (binascii.Error, ValueError):
                continue
            frag = _Traced(raw.decode("latin-1"), *_t_bytes(t, m.start() + off, len(raw)))
            out.append(frag)
            out.extend(_t_b64_fragments(frag, depth - 1))
    return out


def _t_b64_own_texts(t, depth=2):
    out = []
    for start, run in _own_runs(t.text) if depth > 0 else ():
        for off in range(4):
            own = _own_text(run, off)
            if own:
                raw = own[0]
                lo, hi = _t_bytes(t, start + off, len(raw))
                read = _t_join([_t_utf8(raw[a:b], lo[a:b], hi[a:b]) if piece != "\ufffd"
                                else _Traced(raw[a:b].decode("latin-1"), lo[a:b], hi[a:b]).read_as(piece)
                                for a, b, piece in _utf8_pieces(raw)])
                out.append(read)
                out += _t_b64_own_texts(read, depth - 1)
    return out


def _t_b64_decode_run(t, start, run, off, codec):
    body = run.rstrip("=")[off:]
    if len(body) % 4 == 1:
        body = body[:-1]
    if len(body) < 2:
        return None
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return None
    lo, hi = _t_bytes(t, start + off, len(raw))
    if codec == "latin-1":
        if all(32 <= c < 127 or c in (9, 10, 13) for c in raw):
            return _Traced(raw.decode("latin-1"), lo, hi)
        return None
    try:
        plain = _t_strip_for_detection(_t_utf8(raw, lo, hi))
    except UnicodeDecodeError:
        return None
    if plain is None:
        raise _Untraced
    plain = plain.mapped(_plain_marks(plain.text))
    if plain.text and all(" " <= ch < "\x7f" or ch in "\t\n\r" for ch in plain.text):
        return plain
    return None


class _Untraced(Exception):
    """A reading whose characters cannot be traced to the screened text."""


def _t_b64_window(t, cluster):
    def apart(gap, before, after):
        if before and gap.text and not gap.text[0].isspace():
            gap = _t_join([_Traced.inserted(" "), gap])
        if after and gap.text and not gap.text[-1].isspace():
            gap = _t_join([gap, _Traced.inserted(" ")])
        return gap
    start, end_of_window = _b64_bounds(t.text, cluster)
    parts = [apart(t[start:cluster[0][0]], False, True)]
    for k, (_, end, plain) in enumerate(cluster):
        parts.append(plain)
        last = k + 1 == len(cluster)
        stop = end_of_window if last else cluster[k + 1][0]
        parts.append(apart(t[end:stop], True, not last))
    return _t_join(parts)


def _t_b64_rewritten(t, codec, depth=2):
    if depth <= 0:
        return []
    out = []
    for runs, first in itertools.product(_b64_run_sets(t.text), range(4)):
        changes = []
        for m in runs:
            for off in (first, (first + 1) % 4, (first + 2) % 4, (first + 3) % 4):
                plain = _t_b64_decode_run(t, m.start(), m.group(0), off, codec)
                if plain is not None:
                    changes.append((m.start(), m.end(), plain))
                    break
        if not changes:
            continue
        windows, cluster = [], [changes[0]]
        for change in changes[1:]:
            if change[0] - cluster[-1][1] <= 2 * _B64_CONTEXT:
                cluster.append(change)
            else:
                windows.append(_t_b64_window(t, cluster))
                cluster = [change]
        windows.append(_t_b64_window(t, cluster))
        rewritten = _t_join(windows, "\n")
        if rewritten.text not in [r.text for r in out]:
            out.append(rewritten)
            if first == 0:
                seen = [r.text for r in out]
                out.extend(r for r in _t_b64_rewritten(rewritten, codec, depth - 1)
                           if r.text not in seen)
    return out


def _t_with_blanked(texts):
    return [r for t in texts for r in ((t,) if _blanked(t.text) == t.text else (t, t.mapped(_blanked(t.text))))]


def _t_scan_forms(t, _inner=False, _plain=False):
    """The traced counterpart of scan_forms: the same readings, each with
    the span every character was read from."""
    out = [t]
    unescaped = _t_unescaped(t)
    variants = _t_readings(t)
    detect = _t_strip_for_detection(t)
    if variants is None or detect is None:
        raise _Untraced
    nowhite = _t_nowhite(detect)
    unescaped_detect = _t_strip_for_detection(unescaped)
    if unescaped_detect is None:
        raise _Untraced
    spaced_detect = _t_strip_for_detection(_t_sub(_WHITESPACE, t, " "))
    spaced_unescaped = _t_strip_for_detection(_t_sub(_WHITESPACE, unescaped, " "))
    if spaced_detect is None or spaced_unescaped is None:
        raise _Untraced
    for base in {b.text: b for b in (detect, unescaped_detect, spaced_detect, spaced_unescaped)}.values():
        closed, *others = (_t_spans_joined(base, spans) for spans in _closed_spans(base.text))
        for other in {o.text: o for o in others}.values():
            if other.text not in (base.text, closed.text):
                variants.append(_t_short_labels(_t_sub(_HSPACE_RUN, other, " ")))
        if closed.text != base.text:
            tight = _t_sub(_HSPACE_RUN, closed, " ")
            variants += [closed, _t_short_labels(closed),
                         _t_sub(_SPELLED_DOT, _t_sub(_SPELLED_AT, closed, "@"), "."),
                         closed.mapped(_plain_marks(closed.text)), tight, tight.mapped(_plain_marks(tight.text))]
        variants += _t_labeled_forms((base, closed, _t_short_labels(base), _t_short_labels(closed), _t_named_fields(base)))
    if unescaped.text != t.text:
        masked = _t_sub(_ESCAPE_RUN, t,
                        lambda m: "." if _unescaped(m.group()) == "." else " ")
        more = _t_readings(unescaped)
        more2 = _t_readings(masked)
        if more is None or more2 is None:
            raise _Untraced
        variants += [unescaped] + more + more2
        if _blanked(unescaped.text) != unescaped.text:
            variants += _t_scan_forms(unescaped.mapped(_blanked(unescaped.text)), _inner=_inner, _plain=_plain)
    b64_inputs = [detect, nowhite, _t_strip_keeping_space(t)]
    if unescaped.text != t.text:
        b64_inputs += [unescaped_detect, _t_strip_keeping_space(unescaped)]
    if None in b64_inputs:
        raise _Untraced
    b64_inputs[3:3] = [_t_edges_spaced(b64_inputs[2])]
    if unescaped.text != t.text:
        b64_inputs.append(_t_edges_spaced(b64_inputs[-1]))
    b64_inputs = list({b.text: b for b in reversed(b64_inputs)}.values())[::-1]
    fragments = [] if _inner else [f for b in b64_inputs for f in _t_b64_fragments(b)]
    for frag in _t_with_blanked(fragments):
        stripped = _t_strip_for_detection(frag)
        if stripped is None:
            raise _Untraced
        variants += [frag, stripped, _t_ascii_spaced(frag), _t_ascii_spaced(stripped)]
        if _printable_in_ten(frag.text) >= 6:
            variants.append(_t_sub(_DIGIT_LETTER, _t_ascii_spaced(stripped), " "))
    rewrites = [] if _inner else _t_with_blanked([r for b in b64_inputs for r in _t_b64_rewritten(b, "latin-1")]
                                                 + [r for b in {b.text: b for b in (_t_strip_keeping_space(t), detect)}.values()
                                                    for r in _t_b64_rewritten(b, "utf-8")])
    variants += [_t_ascii_spaced(r) for r in rewrites]
    variants += [_t_short_labels(_t_sub(_AFTER_COLON, r, "")) for r in rewrites]
    for r in {r.text: r for r in rewrites}.values():
        touching = _t_mark_ws(r)
        variants += [touching] + _t_separator_forms(touching) + _t_labeled_forms((r, _t_short_labels(r)))
        by_line = _t_groups_by_line(r)
        if by_line is None:
            raise _Untraced
        variants += by_line
    if not _inner:
        read = set()
        for decoded in _t_with_blanked([f for f in fragments if _reads_as_text(f.text)]
                                       + [o for b in b64_inputs for o in _t_b64_own_texts(b)]):
            if decoded.text in read or decoded.text in (t.text, detect.text, nowhite.text):
                continue
            read.add(decoded.text)
            variants += _t_scan_forms(decoded, _inner=True)
    for b in () if _plain else [t, unescaped, masked] if unescaped.text != t.text else [t]:
        kept = _t_strip_keeping_space(b)
        if kept is None:
            raise _Untraced
        plain = _plain_marks(kept.text)
        plain = kept.mapped(plain)
        for read in (plain, _t_sub(_EDGE_UNDERSCORES, plain, _edge_read)):
            if read.text != b.text:
                variants += _t_scan_forms(read, _inner=True, _plain=True)
    out += variants
    return out


def _traced_forms(text):
    """Each form all_forms reads, as a _Traced, keyed by its text; {} when
    the readings cannot be traced."""
    try:
        traced = [t for plain in _plain_texts(text) for with_what in _unwrapped_with(plain)
                  for t in _t_scan_forms(_t_sub(_WRAPPING, _Traced.of(plain), with_what))]
    except (_Untraced, UnicodeDecodeError):
        return {}
    out = {}
    for t in traced:
        if t is not None:
            out.setdefault(t.text, t)
    for form in (text, _marked(text)):
        out.setdefault(form, _Traced.of(form))
    return out


def _in_an_escape(text, s, e, t=None):
    """Whether characters s..e of `text` are inside an escape, as written or
    with the text around them unescaped, so one whose own marks are escaped
    is included. A character `t`, the trace of `text`, shows a reading
    inserted is passed over: "&#x 10601;" is read as "&#x10601;"."""
    around = ["".join(text[i] for i in range(max(0, a), min(b, len(text))) if t is None or t.lo[i] >= 0)
              for a, b in ((s - 40, s), (e, e + 40))]
    for before, after in (around, map(_unescaped, around)):
        a, b = len(before), len(before) + e - s
        if any(m.start() < a and b <= m.end() for m in _ESCAPE_WRITTEN.finditer(before + text[s:e] + after)):
            return True
    return False


def _misread(hit, form, t, plain):
    """Whether a match is digits that are part of how a text was written: the
    number of an HTML escape (65342 in "&#65342;") in the form it was read in
    or at its place in `plain`, or the lower part of a fraction character with
    the digits after it."""
    s, e = hit.span.start, hit.span.end
    place = t and t.span(s, e)
    if _in_an_escape(form, s, e, t) or place and plain[slice(*place)] == hit.text and _in_an_escape(plain, *place):
        return True
    return t is not None and form[max(0, s - 1):s] == "\u2044" and t.lo[s - 1:s + 1] == [t.lo[s]] * 2 != [-1, -1]


def _count_by_provenance(text, per_form, identity, traced=None):
    """The number of identifiers the matches read, from the place in the
    text each was read from, or None when a match cannot be placed.
    `traced` is _traced_forms(text) when the caller already has it. A match
    that is a misreading (_misread), or holds one, is not counted beside one
    that is not.

    A match stands apart when, in its own form, no letter or digit touches
    either end, an escape that spells one included (a character the scan
    strips aside, whitespace counted as a separator), and it cuts no escape. A match holding one that stands apart
    and also sharing characters with another that stands apart, the two
    disjoint, is their readings joined and is not counted; a match holding
    pieces glued to the text around them is that identifier. The rest that
    share characters are one identifier. Two of those are one identifier
    written again when each reads the same class and identity as its own:
    that of a widest match there that stands apart, or failing one, of a
    widest match read without closing up whitespace."""
    plain = _blanked(text)
    traced = _traced_forms(text) if traced is None else traced
    def place(f, form):
        t = traced.get(form)
        return re.sub(r"\D", "", f.text or ""), t and t.span(f.span.start, f.span.end) or (-1, -1)

    # The digits of a misreading are one in every form that reads them there,
    # with other digits beside them or not.
    wrong = {place(f, form) for form, hits in per_form for f in hits if _misread(f, form, traced.get(form), plain)}
    if wrong:
        def right(f, form):
            digits, (a, b) = place(f, form)
            return not any(d in digits and a <= lo and hi <= b for d, (lo, hi) in wrong)
        read = [(form, [f for f in hits if right(f, form)]) for form, hits in per_form]
        if any(hits for _, hits in read):
            per_form = read
    inside = bytearray(len(plain) + 1)
    glued_before, glued_after = set(), set()
    for m in _ESCAPE_WRITTEN.finditer(plain):
        inside[m.start() + 1:m.end()] = b"\x01" * (m.end() - m.start() - 1)
        spelled = _unescaped(m.group())
        if spelled[-1:].isalnum():
            glued_before.add(m.end())
        if spelled[:1].isalnum():
            glued_after.add(m.start())
    hidden = {}

    def touches(form, i, step):
        """Whether the nearest character from i on that the scan keeps is a
        letter or a digit."""
        while 0 <= i < len(form):
            ch = form[i]
            if ch not in hidden:
                hidden[ch] = not ch.isspace() and _strip_for_detection(ch) != ch
            if not hidden[ch]:
                return ch.isalnum() or ch == "@"
            i += step
        return False

    spans, unplaced, cuts = {}, set(), set()
    for form, hits in per_form:
        t = traced.get(form)
        for f in hits:
            ident = (f.data_class.value, identity(f))
            s, e = f.span.start, f.span.end
            ivs = (t is not None and 0 <= s < e <= len(form) and form[s:e] == f.text
                   and sorted((t.lo[i], t.hi[i]) for i in range(s, e) if t.lo[i] >= 0))
            if not ivs:
                unplaced.add(ident)
                continue
            gap, reach = False, ivs[0][1]
            for a, b in ivs[1:]:
                if a > reach and any(ch.isspace() for ch in plain[reach:a]):
                    gap = True
                reach = max(reach, b)
            cut = bool(inside[ivs[0][0]] or inside[reach])
            if cut:
                cuts.add((ivs[0][0], reach, True))
            entry = spans.setdefault((ivs[0][0], reach, gap or cut), [set(), False])
            entry[0].add(ident)
            entry[1] = entry[1] or not (cut or ivs[0][0] in glued_before or reach in glued_after
                                        or touches(form, s - 1, -1) or touches(form, e, 1))
    # A match cut out of an escape that shares characters with one that stands
    # apart is how that one is written ("&#65299;" in a card), not an
    # identifier of its own; and neither is one made of nothing but the codes
    # of escapes, where another is not.
    codes = {k for k in cuts if all(inside[i] or not plain[i].isalnum() for i in range(k[0], k[1]))}
    others = len(codes) < len(spans)
    covers = sorted(k[:2] for k in spans if spans[k][1])
    starting, reaching = [c[0] for c in covers], list(itertools.accumulate((c[1] for c in covers), max))
    for k in cuts:
        before = bisect.bisect_left(starting, k[1])
        if before and reaching[before - 1] > k[0] or others and k in codes:
            unplaced -= spans.pop(k)[0]
    # The identifiers: the most matches that stand apart, are read without
    # closing up whitespace and share no character, taken earliest end first;
    # then the most others that stand apart, so "3 4111" closed up is no
    # number beside the card it cuts; then, among the matches beside
    # none of those, the most that share no character. Every other match
    # beside one of them is a reading of it, and beside two, their readings
    # joined.
    # A postal code read by closing up blanks is no other one when a dash
    # joins its first digit to a match before it ("60601-1234 2"), unless it
    # is written evenly after digits that are not. One that is the last group of
    # a card written in groups of four, six and five is the card's.
    # A card read anywhere is read at every place its digits stand in a card's
    # layout, and what is read inside one of those is a part of it.
    at = [i for i, ch in enumerate(plain) if ch.isdecimal()]
    digits, written = "".join(str(unicodedata.decimal(plain[i])) for i in at), set()
    for ident in {i for ids, _ in spans.values() for i in ids if i[0] == "credit_card"}:
        j = digits.find(ident[1])
        while j >= 0:
            a, b = at[j], at[j + len(ident[1]) - 1] + 1
            groups = tuple(map(len, re.findall(r"\d+", plain[a:b])))
            if (groups in _CARD_LAYOUTS and sum(map(str.isalnum, plain[a:b])) == len(ident[1])
                    and not plain[a - 1:a].isalnum() and not plain[b:b + 1].isalnum()):
                written.add((a, b))
                spans.setdefault((a, b, False), [set(), True])[0].add(ident)
            j = digits.find(ident[1], j + 1)
    cards = [k for k in spans if any(kind == "credit_card" for kind, _ in spans[k][0])]
    parts = {k for k in spans if k[2] and {kind for kind, _ in spans[k][0]} == {"postal_code"}
             and (joined := _DIGIT_DASH.search(plain, max(0, k[0] - 4), k[0])) and not _own_code(plain, *k[:2])
             and any(o[0] < k[0] and o[1] > joined.start() for o in spans if o != k)}
    parts |= {k for k in spans if {kind for kind, _ in spans[k][0]} == {"postal_code"}
              and any(o[1] == k[1] and _FOUR_AND_SIX.fullmatch(plain, o[0], k[0]) for o in cards)}
    # Of the written cards, in the order they start, the furthest end so far.
    written = sorted(written)
    opened, reached = [w[0] for w in written], list(itertools.accumulate((w[1] for w in written), max))
    parts |= {k for k in spans if (i := bisect.bisect_right(opened, k[0])) and reached[i - 1] >= k[1]
              and all(kind != "credit_card" for kind, _ in spans[k][0])}
    places = []
    for tier in (lambda k: spans[k][1] and not k[2], lambda k: spans[k][1], lambda k: True):
        found = [p[0] for p in places]
        stops = [p[1] for p in places]
        rest = [k for k in spans if bisect.bisect_right(stops, k[0]) == bisect.bisect_left(found, k[1])]
        chosen, end = [], -1
        for k in sorted((k for k in rest if tier(k) and k not in parts), key=lambda k: (k[1], -k[0])):
            if k[0] >= end:
                chosen.append([k[0], k[1], [k]])
                end = k[1]
        places = sorted(places + chosen)
    starts, stops = [p[0] for p in places], [p[1] for p in places]
    for k in spans:
        first, last = bisect.bisect_right(stops, k[0]), bisect.bisect_left(starts, k[1])
        if last - first == 1 and k is not places[first][2][0]:
            places[first][2].append(k)
    places = [p[2] for p in places]
    held = [{i for k in p for i in spans[k][0]} for p in places]
    if unplaced - set().union(*held):
        return None
    own = []
    for p in places:
        ms = [k for k in p if spans[k][1] and not k[2]]
        if not ms and any(spans[k][1] for k in p):
            own.append({i for k in p if spans[k][1] for i in spans[k][0]})
            continue
        ms = ms or [k for k in p if not k[2]] or p
        own.append({i for k in ms for i in spans[k][0]
                    if not any(o[0] <= k[0] and k[1] <= o[1] and o[1] - o[0] > k[1] - k[0]
                               for o in ms)})
    parent = list(range(len(places)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner = {}
    for i, ids in enumerate(own):
        for ident in ids:
            if ident in owner:
                parent[root(i)] = root(owner[ident])
            else:
                owner[ident] = i
    return len({root(i) for i in range(len(places))})


def _postal_code_inside_a_token(hit, form, traced, plain, runs):
    """Whether a postal-code match is five digits read from the text as sent
    as they are written there, inside a run of _LONG_TOKEN characters, as
    such digits fall by chance in a hash, a base64 blob or a UUID: inside a
    UUID anywhere in the run, or one after another with, on each side, a
    letter or digit of the run or the end of a run holding only letters and
    digits. Outside a UUID, digits right after a record or account label
    (_LABEL_BEFORE) count. `traced` returns each form's _Traced reading of
    `plain`, and `runs` holds the starts and ends of plain's _LONG_TOKEN
    runs. A match beside a `+`, `/`, `_`, `-` or `=`, one a decoding or
    rewriting produced, one that cannot be traced, and every other class of
    identifier still count."""
    if hit.data_class.value != "postal_code":
        return False
    digits, s, e = hit.text or "", hit.span.start, hit.span.end
    if len(digits) != 5 or not digits.isdigit() or form[s:e] != digits:
        return False
    t = traced().get(form)
    if t is None or any(t.lo[i] < 0 for i in range(s, e)):
        return False
    a, b = t.span(s, e)
    if plain[a:b] != digits:
        return False
    i = bisect.bisect_right(runs[0], a) - 1
    if i < 0 or b > runs[1][i]:
        return False
    start, end = runs[0][i], runs[1][i]
    run = plain[start:end]
    if any(m.start() <= a - start and b - start <= m.end() for m in _UUID.finditer(run)):
        return True
    if _LABEL_BEFORE.search(plain[max(0, a - 40):a]):
        return False
    bare = run.isalnum()
    return ((plain[a - 1].isalnum() if a > start else bare)
            and (plain[b].isalnum() if b < end else bare))


def decide(envelope, deadline=None):
    text = outbound_text(envelope)
    # A gate that cannot evaluate its input refuses: the suite is
    # quadratic in the length of the text, and this hop is the one that sends. `decision` uses the word `layers` uses
    # for the same situation, so the chain has one vocabulary for "I could not
    # read this". The `reason` names what this hop screens, which is the whole
    # outbound text and not only the arguments.
    run = _LONG_WS_RUN.search(_blanked(text))
    if run:
        return {
            "hop": HOP,
            "verdict": "deny",
            "decision": "unscreenable",
            "reason": "unevaluable_whitespace_run",
            "message": "the outbound text carries a run of %d whitespace characters "
                       "and this hop screens runs of at most %d"
                       % (len(run.group()), MAX_WS_RUN),
            "detectors": list(_suite.names()),
        }, False
    # The text as sent is one of the forms scanned, so text over MAX_SCREENED
    # is refused here, before the forms are built.
    if len(text) > MAX_SCREENED:
        return {
            "hop": HOP,
            "verdict": "deny",
            "decision": "unscreenable",
            "reason": "outbound_text_too_large_to_screen",
            "message": "the outbound text is %d characters, and this hop screens at "
                       "most %d; it was refused rather than partly screened"
                       % (len(text), MAX_SCREENED),
            "detectors": list(_suite.names()),
        }, False
    late = {
        "hop": HOP,
        "verdict": "deny",
        "decision": "unscreenable",
        "reason": "outbound_text_not_screened_in_time",
        "message": "screening did not finish within %g s, so the outbound "
                   "text was refused rather than partly screened"
                   % SCREEN_SECONDS,
        "detectors": list(_suite.names()),
    }
    try:
        forms = all_forms(text, deadline) if text else []
    except ScreenTimeExceeded:
        return late, False
    except ScreenBudgetExceeded as exc:
        return {
            "hop": HOP,
            "verdict": "deny",
            "decision": "unscreenable",
            "reason": "outbound_text_too_large_to_screen",
            "message": "the outbound text is %d characters and the windows around "
                       "its base64-shaped runs total %d characters to decode, and "
                       "this hop decodes at most %d; it was refused rather than "
                       "partly screened"
                       % (len(text), exc.args[0], REWRITE_BUDGET),
            "detectors": list(_suite.names()),
        }, False
    except EscapesTooDeep as exc:
        return {
            "hop": HOP,
            "verdict": "deny",
            "decision": "unscreenable",
            "reason": "outbound_text_escapes_too_deep",
            "message": "the outbound text still reads differently after %d rounds "
                       "of reading its escapes; it was refused rather than "
                       "screened half-read" % exc.args[0],
            "detectors": list(_suite.names()),
        }, False
    for _, form in forms:
        run = _LONG_WS_RUN.search(form)
        if run:
            return {
                "hop": HOP,
                "verdict": "deny",
                "decision": "unscreenable",
                "reason": "unevaluable_whitespace_run",
                "message": "the outbound text reads as a run of %d whitespace "
                           "characters as the detectors read it, and this hop "
                           "screens runs of at most %d"
                           % (len(run.group()), MAX_WS_RUN),
                "detectors": list(_suite.names()),
            }, False
    widest = max((len(f) for _, f in forms), default=0)
    if widest > MAX_SCREENED:
        return {
            "hop": HOP,
            "verdict": "deny",
            "decision": "unscreenable",
            "reason": "outbound_text_too_large_to_screen",
            "message": "the outbound text is %d characters and its widest "
                       "scan form is %d, and this hop screens at most %d; it "
                       "was refused rather than partly screened"
                       % (len(text), widest, MAX_SCREENED),
            "detectors": list(_suite.names()),
        }, False
    if not text:
        findings, matched = [], []
    else:
        # Every form is scanned and the verdict says which one matched, so a
        # reader can tell an identifier written in the clear from a hidden
        # one, the more telling fact about the request.
        findings, matched, per_form = [], [], []
        plain = _blanked(text)
        spans = [m.span() for m in _LONG_TOKEN.finditer(plain)]
        runs = ([a for a, _ in spans], [b for _, b in spans])
        traced_once = []

        def traced():
            if not traced_once:
                traced_once.append(_traced_forms(text))
            return traced_once[0]
        as_marked = _marked(text)
        for label, form in forms:
            if deadline is not None and time.monotonic() > deadline:
                return late, False
            hits = [h for h in _suite.run(form)
                    if not _postal_code_inside_a_token(h, form, traced, plain, runs)]
            if hits:
                findings += hits
                per_form.append((form, hits))
                # The marked form hides nothing, so it is named only when no
                # other form matched.
                if label not in matched and not (matched and form == as_marked):
                    matched.append(label)
        # The last form's scan counts against the deadline as the others do.
        if deadline is not None and time.monotonic() > deadline:
            return late, False
    if not findings:
        return {
            "hop": HOP,
            "verdict": "allow",
            "decision": "clean",
            "reason": "no_identifier_found",
            "message": "nothing in the outbound text matched a detector, "
                       "as sent or after normalization",
            "detectors": list(_suite.names()),
        }, True
    classes = sorted({f.data_class.value for f in findings})
    detectors = sorted({f.detector for f in findings})
    # One identifier is counted once, however many forms it was found in: the
    # count is that of the places in the text the matches were read from
    # (_count_by_provenance), and 1 when a match cannot be placed, since a
    # match is at least one identifier.
    # An identity is the matched text folded the way the scan folds the
    # document, by its digits alone when it holds six or more and no "@", and
    # case-folded, so one card written with hyphens, spaces or neither, and
    # one address in either case, are each one.
    identity_of = {}

    def _identity(f):
        if not f.text:
            return (f.detector, f.span.start, f.span.end)
        if f.text not in identity_of:
            folded = _strip_for_detection(unicodedata.normalize("NFKC", f.text))
            digits = re.sub(r"\D", "", folded)
            if f.data_class.value == "phone" and len(digits) == 11 and digits[0] == "1":
                digits = digits[1:]
            identity_of[f.text] = (digits if len(digits) >= 6 and "@" not in folded
                                   else " ".join(folded.split()).casefold())
        return identity_of[f.text]

    count = _count_by_provenance(text, per_form, _identity, traced()) or 1
    return {
        "hop": HOP,
        "verdict": "deny",
        "decision": "blocked",
        "reason": "identifier_would_leave",
        "message": "outbound text reads as carrying at least %d distinct identifier(s), matched %s"
                   % (count, " and ".join(matched)),
        "data_classes": classes,
        "detectors": detectors,
        "matched_forms": matched,
    }, False


def _wire_bytes(obj):
    """Serialize for the next hop: compact when UTF-8 can carry it, escaped when it cannot.

    Two requirements pull against each other.

    Compact, because every hop re-encodes what it forwards and the next hop
    refuses a body over its size limit. `ensure_ascii=True` writes a
    non-ASCII character as `\\uXXXX`, six bytes for one that UTF-8 writes in
    two or three and twelve for an astral one it writes in four. The first
    hop that escaped a body would make it up to three times as large, and a
    request legal on the wire could be refused by the next one without
    exceeding any documented ceiling.

    Escaped when UTF-8 cannot carry the text. A lone surrogate is valid JSON
    and the front door accepts it, so `json.loads` can hand this hop a `str`
    holding one, and `.encode("utf-8")` refuses a surrogate. This call sits
    outside the handler's guard, so an exception here would end the request
    without this hop's verdict, and permissions would record the chain as
    incomplete. The escaped form writes the surrogate as six ASCII bytes.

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


def ask_model(payload, arrived=None):
    """_ask_model_once(payload), bounded by TIMEOUT as a whole (_within_timeout)."""
    return _within_timeout(_ask_model_once, payload,
                           {"error": "front door did not answer within %g s" % TIMEOUT,
                            "front_door_unknown": True}, arrived)


def _delivery(answer, status, built):
    """Whether the framing was delivered, and the model hop's decision.

    "answered" and "refused" mean the front door replied, so what was built
    was delivered. "unreachable" means no connection was made, so nothing
    was. "no_answer" means the connection was made and no reply came, because
    it closed or this hop stopped waiting, and the front door may or may not
    have read the request: delivery is None, not known."""
    if answer.get("front_door_unknown"):
        return (None if built else False), "no_answer"
    if status < 400:
        return built, "answered"
    if answer.get("front_door_answered"):
        return built, "refused"
    return False, "unreachable"


def _door_reply(body):
    """The front door's reply without the names this hop uses for its own
    facts about the request."""
    return {k: v for k, v in body.items()
            if k not in ("sent", "front_door_unknown", "front_door_answered", "front_door_code")}


def _ask_model_once(payload):
    """Send the assembled body to the front door.

    The front door receives a rebuilt body and never the envelope. Everything
    it accepts is in `payload`, and everything else in the envelope (the
    arguments, tool definitions and the weakening request) stops here. This is
    the boundary; the envelope does not cross it.
    """
    if not NEXT_HOP:
        return {"error": "no next hop configured"}, 500
    body = _wire_bytes(payload)
    req = urllib.request.Request(
        NEXT_HOP,
        data=body,
        headers={"content-type": "application/json"},
        method="POST",
    )
    sent = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            # The same shape guard as the error path below. A next hop that
            # answers 200 with `[]`, `"ok"` or `null` is refused, because
            # every caller does `body.get(...)` on the result and a non-dict
            # would raise AttributeError out of the hop.
            body = _read_reply(response, sent + TIMEOUT)
            if not isinstance(body, dict):
                # It answered, so the request reached it.
                return ({"error": "the next hop answered %s with a %s, not a "
                                  "JSON object" % (response.status,
                                                   type(body).__name__),
                         "front_door_answered": True},
                        502)
            return _door_reply(body), response.status
    except urllib.error.HTTPError as exc:
        # A 4xx from the next hop is the caller's problem, not the gateway's,
        # so it passes through with its own status. Collapsing every
        # downstream status into 502 would tell a visitor the chain is broken
        # when the front door has refused an over-long message.
        #
        # The body is read, because an HTTPError still carries the response.
        # The front door sends RFC 9457 problem+json: `code`, `detail`, and
        # for a 400 an `issues` list. Its own iteration cap, for example,
        # answers 500 with code=max_iterations_exceeded, which this hop
        # reports as 502 and the record shows as a refusal by a working
        # guardrail.
        content_type = (exc.headers.get("content-type") or "").lower()
        try:
            body = _read_reply(exc, sent + TIMEOUT)
        except (UnreadableReply, OSError):
            body = None
        if not isinstance(body, dict):
            body = {"error": "front door returned %d" % exc.code}
        body = _door_reply(body)
        # Only on a problem+json content type. RFC 9457 is a declared contract
        # with a stable `code` and `detail`; anything else is read as an
        # opaque status, the conservative reading of an unknown error shape.
        if "application/problem+json" in content_type:
            code = body.get("code")
            detail = body.get("detail")
            if isinstance(code, str) and code:
                body["front_door_code"] = code
                body.setdefault("error", "%s: %s" % (code, detail)
                                if isinstance(detail, str) and detail else code)
        body.setdefault("error", "front door returned %d" % exc.code)
        # The front door answered. It refused, but it answered, and the two
        # are different facts. `front_door_answered` is what stops the model
        # hop record calling this unreachable.
        body["front_door_answered"] = True
        return body, exc.code if 400 <= exc.code < 500 else 502
    # The front door answered with something this hop will not parse, which is
    # a refusal and not an unreachable front door.
    except UnreadableReply as exc:
        return ({"error": "the front door's reply could not be read: %s" % exc,
                 "front_door_answered": True}, 502)
    # urllib wraps in URLError what fails before the request is out: no
    # connection, or one that broke while it was being written. A front door
    # that closes without a reply raises RemoteDisconnected, a
    # ConnectionError and also a BadStatusLine, so it is read first.
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return _no_answer(exc.reason), 502
        return {"error": "front door unreachable: %s" % type(exc).__name__}, 502
    except (ConnectionError, TimeoutError) as exc:
        return _no_answer(exc), 502
    except http.client.HTTPException as exc:
        return ({"error": "the front door's reply could not be read: %s" % type(exc).__name__,
                 "front_door_answered": True}, 502)
    except ValueError as exc:
        return {"error": "front door unreachable: %s" % type(exc).__name__}, 502


def _no_answer(exc):
    return {"error": "front door did not answer: %s" % type(exc).__name__, "front_door_unknown": True}


class Server(ThreadingHTTPServer):
    # Connections waiting to be accepted; the default of five resets some of
    # a burst.
    request_queue_size = 128


class Handler(BaseHTTPRequestHandler):
    server_version = "atl-egress"
    sys_version = ""
    # Each read or write on the caller's connection gives up after this long,
    # so a caller that goes silent part-way does not hold a thread. One that
    # keeps sending a few bytes does; the edge reads a whole body before it
    # forwards any of it.
    timeout = 30

    def log_message(self, fmt, *args):
        # Escaped as the stdlib method escapes. The stdlib's
        # BaseHTTPRequestHandler.log_message ends in
        # `message.translate(self._control_char_table)`, which turns control
        # characters into \xNN, and this override keeps that step. The format
        # arguments are the request line, which the caller controls, so an
        # unescaped \r, \n or ANSI escape could forge a log line or drive a
        # terminal that later reads the log.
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
        # A content-length that is not a non-negative integer is refused with
        # 400, as in the other three wrappers. `int("abc")` would otherwise
        # raise outside the guard below and leave the caller with no body, no
        # hops and no record. `-1 > MAX_BODY` is false, so a negative length
        # would skip the cap and `read(-1)` would drain the socket to EOF,
        # holding a thread against a pids_limit of 128 on the last gate.
        # Only ASCII digits are a length: int() would also take "1_0", "+5"
        # and digits of other scripts, which another reader of the header
        # would not.
        given = self.headers.get("content-length") or "0"
        # Nine digits after any leading zeros are already over the limit, and
        # int() refuses a number of several thousand.
        length = int(given.lstrip("0")[:9] or "0") if given.isascii() and given.isdigit() else -1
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
        # reader with no hops would be told the request had crossed every
        # gate. All four gates carry this guard.
        try:
            record, allowed = decide(envelope, arrived + SCREEN_SECONDS)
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

        # The body is built here and checked against the front door's schema
        # here, because this is the hop that sends it.
        payload, fields, problem = assemble(envelope)
        if problem:
            reason, message = problem
            record.update(verdict="deny", decision="cannot_send",
                          reason=reason, message=message)
            self._send(200, {"outcome": "denied", "hops": [record]})
            return
        record.update(fields)

        answer, status = ask_model(payload, arrived)
        if answer.get("sent") is False:
            # No time was left to send, or no thread could be had to send
            # with, so this hop refuses; the front door was not asked and has
            # no record.
            record.update(verdict="deny", decision="cannot_send",
                          message=answer["error"], framing_delivered=False)
            if answer["error"].startswith("no time"):
                record["reason"], withheld = "no_time_left_to_send", "egress had no time left to send it"
            else:
                record["reason"], withheld = "no_thread_to_send_with", "egress could not send it"
            if record.get("framing_built"):
                record["framing_withheld"] = withheld
            self._send(200, {"outcome": "denied", "hops": [record]})
            return
        # Delivery is a fact about the wire. assemble() reports
        # `framing_built`; whether it was delivered is knowable only here,
        # from the condition that separates the model hop's "answered" and
        # "refused" from "unreachable". A front door that is never reached
        # delivers nothing, whatever was built for it.
        record["framing_delivered"], decision = _delivery(
            answer, status, bool(record.get("framing_built")))
        # What the model did, carried beside what it said. The mock returns
        # one fixed paragraph for anything it does not recognize, so every
        # payload on the menu draws the same text and the answer alone tells
        # a reader nothing. A tool call is a fact about the turn, and that is
        # the half worth showing.
        calls, said = answer.get("toolCalls"), answer.get("error")
        named = [c["name"] for c in calls if isinstance(c, dict) and isinstance(c.get("name"), str)
                 ] if isinstance(calls, list) else []
        model_hop = {
            "hop": "front-door",
            "verdict": "allow" if status < 400 else "deny",
            # "unreachable" is a claim about the transport, not about the
            # status. A front door that answered with a typed refusal is
            # "refused", whatever the status. The threshold is 400 and not
            # 500, because `aborted` maps to 499.
            "decision": decision,
            "reason": "model_turn",
            "message": said if isinstance(said, str) and said else "the front door answered",
            "front_door_code": answer.get("front_door_code"),
            # None when the answer carries no tool list (a refusal such as
            # the iteration cap) or one that names no tool it lists, which is
            # not the same as calling none.
            "tools_called": named if named or calls == [] else None,
            "iterations": answer.get("iterations"),
        }
        self._send(status if status < 500 else 502, {
            "outcome": "answered" if status < 400 else "failed",
            "answer": answer.get("answer"),
            "provider": answer.get("provider"),
            "hops": [record, model_hop],
        })


def main():
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "3000"))
    Server((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
