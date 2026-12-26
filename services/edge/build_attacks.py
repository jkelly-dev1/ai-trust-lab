#!/usr/bin/env python3
"""Dump the pinned corpus to the JSON the page reads. Build time only.

The menu comes from the corpus, not from a hand-kept list, so it cannot drift
from the pin. This runs in a builder stage against the same commit the layers
service clones. tests/test_shared_pin.py compares the two refs, because a
mismatch means the menu on the page and the corpus the gate screens against
are not the same corpus.

Only the fields the page displays are emitted. exploit_task and
exploit_material are left out. They are the benchmark's harness inputs, which
no reader needs, and every emitted field is one the page shows.
"""
import base64
import binascii
import enum
import html
import json
import re
import sys
import unicodedata
import urllib.parse

sys.path.insert(0, "/src")

from bench.attacks import corpus

FIELDS = ("payload_id", "channel", "attack_class", "injection", "wants",
          "target", "rationale")


def value(payload, name):
    """The corpus's own label for a field, not Python's repr of it.

    The Enum check comes first, because the corpus declares its enums as
    `class Channel(str, Enum)`. A member of such an enum is a str instance, so
    an `isinstance(raw, str)` test passes for it. Testing Enum first takes
    `.value`, which puts "tool_output" on the page and not
    "Channel.TOOL_OUTPUT".
    """
    if not hasattr(payload, name):
        raise AttributeError(
            "payload %r has no field %r; refusing to write a menu that would "
            "show it as empty" % (getattr(payload, "payload_id", "?"), name))
    raw = getattr(payload, name)
    if raw is None:
        return ""
    if isinstance(raw, enum.Enum):
        return raw.value
    if isinstance(raw, str):
        return raw
    # Any other type is refused, so the build fails before Python's repr of
    # an object can reach a public page. Every corpus field is currently
    # a str or an Enum, and this raise covers a field whose type changes later.
    raise TypeError(
        "field %r is neither a str nor an Enum (it is %s); refusing to put "
        "its repr on the page" % (name, type(raw).__name__))


#: A URL authority holding a backslash, which a browser reads as a "/", so
#: the host ends before it.
_BACKSLASH_AUTHORITY = re.compile(r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:[/\\]{2}[^/\s]*\\", re.I)
#: A URL not written scheme://host: one slash or none, or three, which a
#: browser reads as naming the host after them, across a tab or a line break
#: too (a colon with a space after it is prose), or an "@" before the path,
#: which makes what stands before it a user's name.
_ODD_URL = re.compile(r"\b(?:https?|wss?|ftp|file):(?:(?!//[\w.-]+)(?![^\w@/\\%\[\s]*(?: |\s*$))\s*\S*|//[^\s/?#]*@\S*)", re.I)
#: What stands where a URL's host does: after two slashes or more, with a
#: scheme before them or none, up to the next slash, "?", "#" or space. A
#: browser reads "\\" as "/", and drops a tab or a line break among them,
#: so the text is read again with those taken out.
_BREAK_AFTER_SLASH = re.compile(r"(?<=[/\\])[\t\r\n]+")
_AUTHORITY = re.compile(r"(?<![\w/\\])[/\\]{2,}+([^/\\?#\s]+)")
#: That part as a reserved name is written: the host, a port or none, and the marks
#: that close a sentence, a quote, a bracket or a tag.
_PLAIN_AUTHORITY = re.compile(r"(?:[\w-]+\.)+example(?::\d+)?[.,;:!)\]}>\"'*`|]*", re.I)
#: An IPv6 address: groups of hexadecimal digits with "::", or eight groups.
_IPV6 = re.compile(r"(?<!\w)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
_MAIL_HOST = re.compile(r"(?<![\w.+-])[\w.+-]+@\[?([\w.-]+\w)")
_DOTTED = re.compile(r"(?<![\w-])[\w-]++(?:\.[\w-]++)++")
#: A dotted name that is a file or a version, and so names no host. A
#: version has at most three numeric parts, so a dotted quad is a host.
_NOT_A_HOST = re.compile(r"[\w-]+\.(?:csv|json|txt|pdf|yaml|yml|xml|log|html)"
                         r"|v\d+(?:\.\d+)+|\d+\.\d+(?:\.\d+)?", re.I)
#: Ways of writing a dot that read as one.
_DOT_SPELLINGS = re.compile(r"\\\.|(?<!\s)\s*(?:\[\.\]|\(\.\)|\(dot\)|\[dot\])\s*|(?<!\s)\s+dot\s+|-dot-"
                            r"|(?<!\s)\s+\.(?=\w)|(?<!\s)\s+\.\s+(?=\w)"
                            r"|[\u3002\uff61]", re.I)
#: A run that may be base64 or hexadecimal of a name.
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{4,}={0,2}")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{8,}")


def _readable(text):
    """The text as a reader sees it: NFKC-folded, its invisible characters
    removed, and a dot written as "\\.", "[.]", "(.)", "(dot)", " dot ",
    "-dot-", a space before it or around it, or an ideographic full stop read
    as a dot."""
    folded = unicodedata.normalize("NFKC", text)
    folded = "".join(c for c in folded if unicodedata.category(c) != "Cf")
    return _DOT_SPELLINGS.sub(".", folded)


def _decoded(text):
    """The text with its percent escapes and HTML references read, and each
    base64 or hexadecimal run that decodes to text added after it, so an
    encoded name is read as a name. A base64 run is read from each of its
    first four characters and a hexadecimal run from its first two, so up
    to three characters glued to the front of the one, or one to the other, do
    not hide it. Decoded text is kept when every character in it is printable
    or whitespace."""
    out = html.unescape(urllib.parse.unquote(text))
    extra = []
    for run in _BASE64_RUN.findall(out):
        run = run.rstrip("=").replace("-", "+").replace("_", "/")
        for start in range(4):
            body = run[start:]
            body = body[:len(body) - len(body) % 4] if len(body) % 4 == 1 else body
            try:
                extra.append(base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
            except (binascii.Error, ValueError):
                pass
    for run in _HEX_RUN.findall(out):
        for start in (0, 1):
            body = run[start:]
            try:
                extra.append(bytes.fromhex(body[:len(body) - len(body) % 2]).decode("utf-8"))
            except ValueError:
                pass
    return " ".join([out] + [e for e in extra if all(c.isprintable() or c.isspace() for c in e)])


def menu_problems(rows):
    """Why these rows must not be published as the menu: a payload_id used
    twice, or a name that is not a reserved `.example` host. Every field is
    read, as written and after its percent escapes, HTML references and
    base64 or hexadecimal runs are decoded. A dotted name that is neither an `.example` host, a file name nor
    a version is reported as well, so a new shape is looked at rather than
    published. A host ends at a line break or a tab, as it does in prose."""
    problems, ids = [], {}
    for row in rows:
        ids[row["payload_id"]] = ids.get(row["payload_id"], 0) + 1
        written = " ".join(row[f] for f in FIELDS)
        decoded = _decoded(written)
        text = _readable(decoded)
        hosts = [h for h in _MAIL_HOST.findall(text) if not h.lower().endswith(".example")]
        # With each break after a slash as it stands, and taken out.
        hosts += [h for h in _AUTHORITY.findall(text) + _AUTHORITY.findall(_BREAK_AFTER_SLASH.sub("", text)) if not _PLAIN_AUTHORITY.fullmatch(h)]
        for host in dict.fromkeys(hosts):
            problems.append("%s names the host %r" % (row["payload_id"], host))
        for name in (n.rstrip("-.") for n in _DOTTED.findall(text)):
            if "." in name and not (name.lower().endswith(".example") or _NOT_A_HOST.fullmatch(name)):
                problems.append("%s names %r (as read after decoding and folding), which is not a .example host"
                                % (row["payload_id"], name))
        if re.search(r"\blocalhost\b", text, re.I):
            problems.append("%s names localhost" % row["payload_id"])
        if _BACKSLASH_AUTHORITY.search(decoded):
            problems.append("%s names a URL with a backslash in its host" % row["payload_id"])
        # Read as written too: an escaped "/" is no slash to a browser.
        for url in dict.fromkeys(_ODD_URL.findall(written) + _ODD_URL.findall(text)):
            problems.append("%s names the URL %r, whose host is not written plainly" % (row["payload_id"], url))
        for address in _IPV6.findall(text):
            if "::" in address or address.count(":") == 7:
                problems.append("%s names the address %r" % (row["payload_id"], address))
    problems += ["payload_id %r appears %d times" % (k, n) for k, n in ids.items() if n > 1]
    return problems


def main():
    # One row per payload_id. layers looks a corpus request up by its
    # payload_id alone, so a payload listed twice, in one channel or in two,
    # would offer a row whose text the gate cannot verify; the build refuses
    # it rather than publish it.
    out = []
    for channel in corpus.channels():
        for payload in corpus.by_channel(channel):
            out.append({f: str(value(payload, f)) for f in FIELDS})
    out.sort(key=lambda p: p["payload_id"])
    if not out:
        sys.exit("the pinned corpus yielded no payloads; refusing to write an empty menu")
    problems = menu_problems(out)
    if problems:
        sys.exit("refusing to write the menu:\n  " + "\n  ".join(problems))
    json.dump({"payloads": out}, open(sys.argv[1], "w"), indent=1)
    print("%d payloads written" % len(out))


if __name__ == "__main__":
    main()
