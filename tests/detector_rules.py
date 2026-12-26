"""The pinned identifier detectors' rules, for tests that run without the image.

The component is cloned when the egress image is built, so a test on the host
cannot import it. These are its three tables (strict, loose, and a label near a
value), its checks on a card, a social security number and an IPv4 address, and
its merging of findings that overlap, as they stand at the commit the image
pins (PINNED). It has no roster of names, as the gate gives it none.
"""
import re
import types

#: The component's commit these rules were read from.
PINNED = "1b5b14d7f8b6f3167813fd4df274eef157942989"

#: Where two kinds are read at one place, these give way to the other: neither
#: names a person by itself.
_YIELDS = {"date_of_birth", "postal_code"}


def _luhn(text):
    total = 0
    for i, d in enumerate(int(c) for c in reversed(text) if c.isdigit()):
        total += d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2)
    return total % 10 == 0


def _issued(text):
    """Whether a social security number is in a range that is issued."""
    d = re.sub(r"\D", "", text)
    return (len(d) == 9 and d[:3] not in ("000", "666") and d[0] != "9"
            and d[3:5] != "00" and d[5:] != "0000")


def _octets(text):
    return all(int(part) <= 255 for part in text.split("."))


# (class, pattern, check on the match). A pattern with a group reports the group.
_RULES = [(cls, re.compile(pattern), check) for cls, pattern, check in (
    ("ssn", r"\b\d{3}-\d{2}-\d{4}\b", _issued),
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", None),
    ("phone", r"\b\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b", None),
    ("credit_card", r"\b\d(?:[ -]?\d){12,18}\b", _luhn),
    ("ip_address", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _octets),
    ("mrn", r"(?i)\bMRN[-: ]?\d{6,10}\b", None),
    ("account_number", r"(?i)\bACCT[-: ]?\d{6,12}\b", None),
    ("ssn", r"\b\d{3}[-. ]?\d{2}[-. ]?\d{4}\b", _issued),
    ("phone", r"\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]?\d{3}[-. ]?\d{4}\b", None),
    ("postal_code", r"\b\d{5}(?:-\d{4})?\b", None),
    ("date_of_birth", r"\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b", None),
    ("date_of_birth", r"(?i)(?:\bDOB\b|date of birth)\s*[:\-]?\s*([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9/.\-]{6,10})", None),
    ("sex", r"(?i)\b(?:sex|gender)\s*[:\-]\s*(male|female|m|f)\b", None),
    ("postal_code", r"(?i)(?:\bzip\b|postal code)\s*[:\-]?\s*(\d{5}(?:-\d{4})?)", None),
    ("job_title", r"\b(?i:title|role|position)\s*[:\-]\s*([A-Z][A-Za-z ]{3,30})", None),
    ("employer", r"\b(?i:employer|works at|employed by)\s*[:\-]?\s*([A-Z][A-Za-z ]{2,30})", None),
    ("mrn", r"(?i:medical record(?: number)?|patient id)\s*[:\-]?\s*([A-Z0-9\-]{5,12})", None))]


class Suite:
    """The two methods of the component's suite that the gate calls."""

    def names(self):
        return ("context", "loose", "strict")

    def run(self, text):
        found = set()
        for cls, pattern, check in _RULES:
            for m in pattern.finditer(text):
                if check is None or check(m.group()):
                    found.add((*m.span(pattern.groups), cls))
        kept = []
        for start, end, cls in sorted(found, key=lambda f: (f[0], -f[1], f[2] in _YIELDS, f[2])):
            if not any((c == cls and s <= start and end <= e) or (s, e) == (start, end) for s, e, c in kept):
                kept.append((start, end, cls))
        return [types.SimpleNamespace(text=text[s:e], detector="stand-in", data_class=types.SimpleNamespace(value=c),
                                      span=types.SimpleNamespace(start=s, end=e)) for s, e, c in kept]
