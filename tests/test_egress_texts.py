"""What the egress gate reads in texts written to be hard to read.

Each text in egress_texts.json holds a known number of made-up identifiers,
written in fragments, escapes, base64 or other digits, and the gate's reading
of it by the pinned detectors' rules (detector_rules.py): the verdict, the kinds, the count and
the forms that matched. A count is never above the number written.
"""
import json
import re
from pathlib import Path

import pytest

from detector_rules import Suite as _detector_like_suite

TEXTS = json.loads((Path(__file__).resolve().parent / "egress_texts.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("text", [text for text, _, _ in TEXTS], ids=range(len(TEXTS)))
def test_every_form_read_of_a_hard_text_is_traced_to_it(egress, text):
    text = egress.outbound_text({"prompt": text})
    assert {f for _, f in egress.all_forms(text)} - set(egress._traced_forms(text)) == set()


@pytest.mark.parametrize("text, written, reading", TEXTS, ids=range(len(TEXTS)))
def test_a_text_that_is_hard_to_read_is_read_as_it_was_reviewed(egress, monkeypatch, text, written, reading):
    monkeypatch.setattr(egress, "_suite", _detector_like_suite())
    record, _ = egress.decide({"prompt": text})
    count = re.search(r"at least (\d+) distinct", record["message"])
    assert [record["verdict"], record.get("data_classes"), int(count.group(1)) if count else 0,
            record.get("matched_forms")] == reading
    assert reading[2] <= written
