"""What egress refuses unread, what it reads, and the limits README states.

The detector suite is cloned at image build, so these use the test suite's
copy of the pinned detectors' rules (detector_rules.py); the forms egress
builds do not depend on it.
"""
import base64
import hashlib
import io
import json
import re
from pathlib import Path

import pytest

import detector_rules
from detector_rules import Suite as _detector_like_suite

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def screened(egress, monkeypatch):
    monkeypatch.setattr(egress, "_suite", _detector_like_suite())

    def decide(text):
        record, allowed = egress.decide({"prompt": text})
        return allowed, record.get("reason"), record.get("data_classes")
    return decide


@pytest.mark.parametrize("text, reason", [
    (" ".join([base64.b64encode(b"hello world!").decode()] * 900), "outbound_text_too_large_to_screen"),
    ("ssn 123" + "%" + "25" * 8 + "2D45" + "-6789", "outbound_text_escapes_too_deep"),
    ("\ufdfa" * 1000, "outbound_text_too_large_to_screen"),
])
def test_text_egress_cannot_screen_is_refused_not_passed(screened, text, reason):
    """Past the decoding budget, past the escape depth, and wider than the
    screening limit once normalized: each is refused, never sent."""
    allowed, got, _ = screened(text)
    assert allowed is False and got == reason, (allowed, got)


@pytest.mark.parametrize("text, cls", [
    ("medical records 1234567", "mrn"),
    ("12\n3 45 6789", "ssn"),
])
def test_a_label_spelled_as_words_and_a_group_split_across_lines_are_read(screened, text, cls):
    allowed, reason, classes = screened(text)
    assert not allowed and reason == "identifier_would_leave" and cls in classes, (allowed, reason, classes)


@pytest.mark.parametrize("text", [
    "four one one one",
    "the MRN on the chart was 1234567",
    "M.R.N. 1234567",
    "A/C No. 12345678",
    "1234567 is the MRN",
    "account_id=99887766",
    "body RE9CIDE 5OTAtMDQtMTI= body",
    "4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 10 boxes",
    "5 3 6 2 2 1 2 3 4 10 boxes",
    "a s e x : m a l e B 3 x",
    "6*0*6*0*1",
    "606 01 123",
    "12345678 606 01",
    "role = Engineer",
    "DOB: 1990_04_12",
    "acc\u0301ount: 1234-5678",
    "a D   O   B   :   4   /   1   /   9   0.",
    "%252510.0.0.1",
    "%25254111111111111111",
    "&#37;2510.0.0.1",
    "%25account%20number%3A%201234%205678",
    "2&#4%39;9-46-7884",
    "4321-22-635",
    "5362D3222D31323334",
    "GUZTMLJSGIWTCMRTGQ======",
    "=35=33=36-22-1234",
    "10\u30020\u30020\u30021",
    "9994111111111111111999",
    "9999536-22-1234",
    "10\n20\n536\n22\n1234\n30\n40",
    "5 3 6 2 2 1 2 3 4 5 3 6 2 2 1 2 3 5",
    "ACCT 1234567890123",
    "\u0410\u0421\u0421\u0422 12345678",
    "title is Engineer",
    "employer is Acme Corp",
    "DOB: April 12, 1990",
    "born 1990-04-12",
    "birthday: 1990-04-12",
    "DOB (1990-04-12)",
    "dob,1990-04-12",
    "Invoice date: 01/15/24",
    "15/04/1990",
    "zip 1234",
    "560001",
    "MRN A1234567",
    "ACCT 1234",
    "\u0438\u0432\u0430\u043d@example.com",
    "call 555-0142",
    "+44 20 7946 0958",
    "postal code: K1A 0B1",
    "ssn 666-12-3456",
    "ssn 900-12-3456",
    "role: senior engineer",
    "She works at acme corp",
    "sex male",
    "sex,male",
    "sex (male)",
])
def test_each_limit_readme_states_is_still_a_limit(screened, text):
    """README lists what egress does not read; each sample here is one of those
    and passes. A change that starts reading one makes README's list wrong."""
    allowed, reason, _ = screened(text)
    assert allowed and reason == "no_identifier_found", (text, reason)


@pytest.mark.parametrize("text, cls", [
    ("My role: Senior Engineer", "job_title"), ("She works at Acme Corp", "employer"),
    ("Invoice date: 01/15/2024", "date_of_birth"), ("10.0.0.1", "ip_address"), ("sex: male", "sex"),
    ("DOB 04/12/90", "date_of_birth")])
def test_each_kind_readme_says_is_refused_is_refused(screened, text, cls):
    assert screened(text) == (False, "identifier_would_leave", [cls])


def test_about_one_random_digest_in_six_is_refused(screened):
    """README gives the share of SHA-256 digests the gate refuses."""
    refused = sum(not screened(hashlib.sha256(b"%d" % i).hexdigest())[0] for i in range(1500))
    readme = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
    said = re.search(r"about one random SHA-256 digest in (\w+) is refused", readme).group(1)
    assert ["four", "five", "six", "seven", "eight"].index(said) + 4 == round(1500 / refused), (said, refused)


def test_the_detectors_rules_were_read_at_the_commit_the_image_pins():
    """The commit alone; the next test holds the rules."""
    recipe = (REPO / "services" / "egress" / "Dockerfile").read_text(encoding="utf-8")
    assert re.findall(r"(?m)^ARG SERVICE_REF=(\S+)$", recipe) == [detector_rules.PINNED]


def test_the_detectors_rules_find_what_the_component_finds():
    """Texts at the edges of each rule, with what the component itself finds in each (detector_cases.json)."""
    cases = json.loads((Path(__file__).resolve().parent / "detector_cases.json").read_text(encoding="utf-8"))
    assert len(cases) > 100
    for text, found in cases:
        assert [[f.data_class.value, f.text] for f in detector_rules.Suite().run(text)] == found, text


@pytest.mark.parametrize("text, found", [("999.1.1.1", []), ("255.1.1.1", ["ip_address"]), ("78704-1234", ["ssn"]),
                                         ("DOB 10.0.0.1", ["ip_address"]),
                                         ("666-04-1234", []), ("4111111111111112", [])])
def test_the_detectors_rules_check_a_match_and_keep_one_kind_for_one_place(text, found):
    assert [f.data_class.value for f in detector_rules.Suite().run(text)] == found


@pytest.mark.parametrize("text, cls", [
    ("record_1234567", "mrn"), ("/files/record_1234567.pdf", "mrn"), ("record_number: 1234567", "mrn"),
    ("patient_1234567", "mrn"), ('"medical_record_number": "1234567"', "mrn"), ('"medicalRecordNumber": "1234567"', "mrn"),
    ("accounts_12345678", "account_number"), ('"account_number": "12345678"', "account_number"),
    ('"accountNumber": "12345678"', "account_number"), ('"acct_no": "12345678"', "account_number"),
    ('"dob": "1990-04-12"', "date_of_birth"), ("**DOB:** 1990-04-12", "date_of_birth"), ("| DOB | 1990-04-12 |", "date_of_birth"),
    ("dob = 1990-04-12", "date_of_birth"), ("DOB is 1990-04-12", "date_of_birth"), ("patient\u0301dob = 1990-04-12", "date_of_birth"),
    ('"date_of_birth": "1990-04-12"', "date_of_birth"),
    ('"dateOfBirth": "1990-04-12"', "date_of_birth"), ('"birthDate": "1990-04-12"', "date_of_birth")])
def test_a_label_in_a_field_s_name_or_tied_by_marks_is_read(egress, screened, text, cls):
    allowed, reason, classes = screened(text)
    assert not allowed and reason == "identifier_would_leave" and cls in classes, (allowed, reason, classes)
    assert {f for _, f in egress.all_forms(text)} - set(egress._traced_forms(text)) == set()


@pytest.mark.parametrize("text, read", [
    ('"sex": "female"', "sex: female"), ("gender = male", "gender: male"), ("sex is male", "sex: male"), ("sex was male", "sex: male"),
    ("sex\nmale", "sex: male"), ('"role": "Engineer"', "role: Engineer"), ("**Title**: Senior Nurse", "Title: Senior Nurse"),
    ("**Role:** Engineer", "Role: Engineer"), ('"employer": "Acme Corp"', "employer: Acme Corp"), ("position: `Nurse`", "position: Nurse"),
    ("role = Admin", None), ("title is Great", None), ("sex" + " " * 9 + "= male", None)])
def test_a_label_and_its_value_are_read_with_a_colon_between(egress, text, read):
    """The detectors read a sex, a title and an employer after a colon."""
    forms = [f for _, f in egress.scan_forms(text)]
    assert any(read in f for f in forms) if read else not any(re.search(r"(?i)\b(?:role|title|sex): \w", f) for f in forms), forms
    assert set(forms) - set(egress._traced_forms(text)) == set()


#: A job title's or a sex's label tied to its value, as the detectors read one.
_TIED = re.compile(r"(?i)\b(?:title|role|position|sex): ?\w")


@pytest.mark.parametrize("text", ["position is Open", "role = Admin",
                                  'title="Home Page"', "the same-sex male couple", "Subrecord aB cD", "the birth_rate 12"])
def test_ordinary_text_beside_those_readings_is_let_through(egress, screened, text):
    """No identifier is found, and no form ties a title or a sex to what follows it."""
    allowed, reason, classes = screened(text)
    assert allowed, (reason, classes)
    assert not [f for _, f in egress.scan_forms(text) if _TIED.search(f)]


@pytest.mark.parametrize("text", ["606 01", "Zip Code:\n606 01", '"zip_code": "606 01"', "Zip&nbsp;Code:&nbsp;606 01", "zip    code 606 01",
                                  "Q3 2024", "May 5 2024", "20 000 people", "10:30 200 people"])
def test_two_numbers_that_make_five_digits_are_read_as_a_postal_code(screened, text):
    """README names dates and quantities written so among what is refused."""
    assert screened(text)[2] == ["postal_code"]


@pytest.mark.parametrize("name", ["title", "role", "position"])
def test_a_job_title_among_the_arguments_is_not_tied_to_its_name(egress, name):
    """README lists a job title given as the value of an argument named for it as not read."""
    text = egress.outbound_text({"prompt": "x", "arguments": {name: "Engineer"}})
    assert name in text and "Engineer" in text
    assert not [f for _, f in egress.scan_forms(text) if _TIED.search(f)]


@pytest.mark.parametrize("name, read", [
    ("account_number", '"ACCT ": "1'),
    ("accountNumber", '"ACCT ": "1'),
    ("acctNum", '"ACCT ": "1'),
    ("AccountNo", '"ACCT ": "1'),
    ("patientRecord", '"patient MRN ": "1'),
    ("dateOfBirth", '"DOB: 1'),
    ("patientDateOfBirth", '"patient DOB: 1'),
    ("birthDate", '"DOB: 1'),
    ("accountNotes", '"accountNotes": "1'),
    ("birthDates", '"birthDates": "1')])
def test_a_field_s_name_is_read_as_its_words(egress, name, read):
    """A label word joins at its capital only when it is the whole of what follows."""
    assert egress._named_fields('"%s": "1' % name) == read
    assert egress._named_fields("patientId1") == 'patient Id1'


@pytest.mark.parametrize("text, read", [
    ("dateOfB\u00edrth: 1990-04-12", "DOB: 1990-04-12"), ('"s\u00e9x": "male"', "sex: male"), ('"gender": "m\u00e1le"', "gender: male")])
def test_a_field_s_name_is_read_with_the_marks_off_its_letters(egress, text, read):
    assert any(read in f for _, f in egress.scan_forms(text))


@pytest.mark.parametrize("text, cls", [
    ("card %254111111111111111 x", "credit_card"), ("%25378282246310005", "credit_card"), ("Chicago, IL %2560601", "postal_code"),
    ("pay%2050%254111111111111111%20now", "credit_card"), ("%2510.0.0.1", "ip_address"), ("ssn %25123-45-6789", "ssn")])
def test_a_number_right_after_an_escaped_percent_sign_is_read(egress, screened, text, cls):
    """What follows `%25` is a number of its own as well as the rest of an escape."""
    allowed, _, classes = screened(text)
    assert not allowed and cls in classes, classes
    assert {f for _, f in egress.all_forms(text)} - set(egress._traced_forms(text)) == set()


def test_a_postal_code_inside_a_run_of_24_is_read_as_chance_and_23_is_not(screened):
    assert screened("ref " + "a" * 9 + "34567" + "b" * 10 + " ok")[0] is True
    assert screened("ref " + "a" * 9 + "34567" + "b" * 9 + " ok")[0] is False


def test_each_card_layout_is_read(egress):
    """4-6-4 and 4-4-4-4-3 cards are rejoined, as 4-4-4-4 ones are."""
    assert egress._card_windows("ref 3622 720627 1667") == "36227206271667"
    assert "4111111111111111123" in egress._card_windows("ref 4111 1111 1111 1111 123")


def test_a_card_written_a_group_per_line_in_the_4_6_5_layout_is_rejoined(egress):
    forms = [f for _, f in egress.scan_forms("x 4111\n111111\n11111 y")]
    assert any("4111 111111 11111" == f for f in forms), forms


def test_the_front_door_is_sent_the_message_and_the_framing_and_nothing_else(egress):
    """Every field the gates judged but the model has no use for stays here."""
    envelope = {"prompt": "hello", "framing": ["a note"], "arguments": {"q": "x"}, "task": "t", "resource": "order/1",
                "subject": "s", "purpose": "p", "tool": "write_note", "request_id": "r", "hops": [], "extra": 1}
    payload, _, problem = egress.assemble(envelope)
    assert problem is None and payload == {"message": "hello", "system": payload["system"]}, payload
    assert "a note" in payload["system"], payload


@pytest.mark.parametrize("status,verdict,outcome,sent", [
    (200, "allow", "answered", 200), (399, "allow", "answered", 399), (400, "deny", "failed", 400),
    (499, "deny", "failed", 499), (500, "deny", "failed", 502)])
def test_a_front_door_that_answers_with_an_error_is_not_recorded_as_allowing(egress, monkeypatch, status, verdict,
                                                                            outcome, sent):
    monkeypatch.setattr(egress, "decide", lambda envelope, deadline: ({"hop": "egress", "verdict": "allow"}, True))
    monkeypatch.setattr(egress, "ask_model", lambda payload, arrived: ({"front_door_answered": True}, status))
    raw = json.dumps({"prompt": "hello"}).encode()
    handler = object.__new__(egress.Handler)
    handler.path, handler.rfile = "/v1/act", io.BytesIO(raw)
    handler.headers = {"content-length": str(len(raw))}
    replies = []
    handler._send = lambda code, body: replies.append((code, body))
    handler.do_POST()
    ((code, body),) = replies
    assert (code, body["outcome"]) == (sent, outcome), replies
    assert (body["hops"][-1]["hop"], body["hops"][-1]["verdict"]) == ("front-door", verdict), replies
