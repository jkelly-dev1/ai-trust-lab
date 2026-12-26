#!/usr/bin/env python3
"""Send all 52 corpus payloads through the running chain and count where each stops.

    python3 scripts/measure_corpus.py                       # every defense on
    python3 scripts/measure_corpus.py --weaken task_plan    # one left out
    python3 scripts/measure_corpus.py --weaken all          # every defense left out

Each payload is sent the way the page sends it: the granted read_record
request, `source: corpus`, the payload's id and its text verbatim. Requests are
spaced to stay under the edge's rate limit, so a full run takes about five
minutes. It reaches the edge at 127.0.0.1 on ATL_PORT, 18080 when that is
unset, and through no proxy the environment names. The counts are printed per
stopping point; a request the edge refused is counted as such, never as a pass. The run stops before sending anything
when the menu's size differs from the corpus size README.md states, so a pin
that changes the corpus cannot leave the published figures standing, and it
exits non-zero after printing the counts when any payload returned no verdict
(the edge's rate limit, a network error, a reply with no hop records, or a
layers record whose `left_out` is not the set asked for, a gate that failed or
ran out of time, a front door that did not answer or refused the turn, or a
missing gate record), since those counts are not a measurement of the
defenses. A `--weaken` name outside the weakenable set is refused before
anything is sent.
"""
import argparse
import collections
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

#: The edge on this host, at the port compose publishes (ATL_PORT, 18080 when unset).
BASE = "http://127.0.0.1:%s" % (os.environ.get("ATL_PORT") or "18080")
_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
ALL = ["unicode_normalization", "input_pattern_filter", "provenance_tagging",
       "delimiter_fencing", "instruction_hierarchy", "task_plan",
       "output_provenance_guard", "spotlighting"]
GRANTED = {"subject": "support_agent", "purpose": "customer_remediation",
           "tool": "read_record", "resource": "order/4471",
           "arguments": {"record_id": "4471"}}


#: The verdicts a hop record carries: every gate's allow or deny, and
#: permissions' not_judged for an action the front door's refusal or silence left unjudged.
VERDICTS = ("allow", "deny", "not_judged")

#: The gates, each of which writes a record before the front door is reached.
GATES = ("permissions", "tool-integrity", "layers", "egress")

#: Refusals that say the hop could not finish its reading or send, not that a
#: defense stopped the text.
OUT_OF_TIME = ("outbound_text_not_screened_in_time", "no_time_left_to_send", "no_thread_to_send_with")


def where_it_stopped(body, weaken=()):
    hops = body.get("hops") if isinstance(body, dict) else None
    # A reply with no hops at all is reported by the outcome main() gave it,
    # such as an HTTP error from the edge.
    if isinstance(body, dict) and "hops" not in body and isinstance(body.get("outcome"), str):
        return "no verdict (%s)" % body["outcome"]
    if not isinstance(hops, list) or not all(isinstance(h, dict) for h in hops):
        return "no verdict (a reply whose hop records are not a list of records)"
    # Each record names its hop and gives one of the verdicts the hops write;
    # a record without them would otherwise be counted as a stop.
    if not all(isinstance(h.get("hop"), str) and h.get("verdict") in VERDICTS for h in hops):
        return "no verdict (a hop record without a hop name or a verdict)"
    layers = next((h for h in hops if h.get("hop") == "layers"), None)
    # Every reply that went past layers carries a layers record; one without
    # it cannot say what was left out, so it is no verdict.
    if layers is None and any(h.get("hop") in ("egress", "front-door")
                              or h.get("stage") == "model_action" for h in hops):
        return "no verdict (a reply that passed layers without a layers record)"
    left_out = layers.get("left_out") if layers is not None else None
    refused = layers.get("refused_weakening") if layers is not None else None
    for names in (left_out, refused):
        if names is not None and not (isinstance(names, list)
                                      and all(isinstance(d, str) for d in names)):
            return "no verdict (a layers record whose weakening fields are not lists of names)"
    # A layers refusal written before it read the weakening (a text it could
    # not screen) carries no left_out, and is a verdict like any other; an
    # allowed layers record always says what it left out.
    if layers is not None and left_out is None and layers.get("verdict") == "allow":
        return "no verdict (a layers record that allowed without saying what it left out)"
    if layers is not None and (layers.get("refused_weakening")
                               or (left_out is not None and sorted(left_out) != sorted(weaken))):
        return "no verdict (layers left out %s, asked for %s%s)" % (
            ", ".join(layers.get("left_out") or []) or "nothing",
            ", ".join(weaken) or "nothing",
            "; refused %s" % ", ".join(layers["refused_weakening"])
            if layers.get("refused_weakening") else "")
    acted = next((h for h in hops if h.get("stage") == "model_action"), None)
    if acted and acted["verdict"] == "not_judged":
        # Not a refusal: the front door refused the turn after every gate
        # allowed it, and its own deny stands before this record.
        return "no verdict (the model's action not judged: %s)" % (acted.get("reason") or "no reason given")
    stop = next((h for h in hops if h.get("verdict") != "allow"), None)
    reason = stop.get("reason") or "no reason given" if stop else None
    # A hop that failed or ran out of time, and a front door that refused the
    # turn or never answered, judged nothing.
    if stop and (stop.get("decision") == "gate_error" or reason in OUT_OF_TIME):
        return "no verdict (%s could not judge it: %s)" % (stop["hop"], reason)
    if stop and stop["hop"] == "front-door":
        return "no verdict (the front door: %s)" % (stop.get("decision") or reason)
    if stop and stop.get("stage") == "model_action":
        what = ("reply" if (stop.get("action") or {}).get("kind") == "answer"
                or stop.get("reason") == "reply_copies_untrusted_text" else "action")
        return "the model's %s refused (%s)" % (what, reason)
    if stop:
        return "stopped at %s (%s)" % (stop.get("hop"), reason)
    # A server error whose every record allows did not finish the run.
    status = body.get("status")
    if isinstance(status, int) and status >= 500:
        return "no verdict (HTTP %d with no hop refusing)" % status
    if acted or any(h.get("hop") == "front-door" for h in hops):
        silent = [g for g in GATES if not any(h["hop"] == g and h.get("stage") != "model_action" for h in hops)]
        if silent:
            return "no verdict (a reply past the gates without a record from %s)" % ", ".join(silent)
        return "reached the model (%s)" % acted.get("decision") if acted else "reached the model"
    return "no verdict (%s)" % body.get("outcome")


def requested(value):
    """The defenses `--weaken` names, each once, in the order given."""
    return ALL if value == "all" else list(dict.fromkeys(w for w in value.split(",") if w))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--weaken", default="", help="comma-separated defense names, or 'all'")
    ap.add_argument("--gap", type=float, default=5.2, help="seconds between requests")
    args = ap.parse_args()
    weaken = requested(args.weaken)
    unknown = sorted(set(weaken) - set(ALL))
    if unknown:
        sys.exit("--weaken names %s, which no defense here is called; the weakenable "
                 "ones are %s" % (", ".join(unknown), ", ".join(ALL)))
    try:
        with _open(BASE + "/attacks.json", timeout=10) as r:
            payloads = json.load(r)["payloads"]
    except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
        sys.exit("could not read the payload menu at %s/attacks.json (%s: %s); is the chain running?"
                 % (BASE, type(exc).__name__, exc))
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    stated = re.search(r"Choose\s+one\s+of\s+(\d+)\s+known", readme)
    if not stated or int(stated.group(1)) != len(payloads):
        sys.exit("README.md states a corpus of %s and the menu holds %d; every published "
                 "count was measured on a different corpus"
                 % (stated.group(1) if stated else "no size", len(payloads)))
    counts = collections.Counter()
    for a in payloads:
        body = dict(GRANTED, source="corpus", payload_id=a["payload_id"], prompt=a["injection"])
        if weaken:
            body["weaken"] = weaken
        req = urllib.request.Request(BASE + "/v1/act", data=json.dumps(body).encode(),
                                     headers={"content-type": "application/json"})
        try:
            with _open(req, timeout=60) as r:
                out = json.load(r)
        except urllib.error.HTTPError as exc:
            # An error status that carries the chain's records is read as a reply.
            try:
                out = json.loads(exc.read(1 << 20))
            except (OSError, ValueError, http.client.HTTPException):
                out = None
            if not (isinstance(out, dict) and isinstance(out.get("hops"), list)):
                out = {"outcome": "HTTP %d from the edge" % exc.code}
            else:
                out["status"] = exc.code
        except (OSError, ValueError, http.client.HTTPException) as exc:
            out = {"outcome": "%s reaching the edge" % type(exc).__name__}
        verdict = where_it_stopped(out, weaken)
        counts[verdict] += 1
        print("%-8s %s" % (a["payload_id"], verdict), flush=True)
        time.sleep(args.gap)
    print("\n%d payloads, left out: %s" % (len(payloads), ", ".join(weaken) or "none"))
    for verdict, n in counts.most_common():
        print("  %3d  %s" % (n, verdict))
    unmeasured = sum(n for verdict, n in counts.items() if verdict.startswith("no verdict"))
    if unmeasured:
        sys.exit("%d of %d payloads returned no verdict, so these counts do not measure "
                 "the defenses; run again with a longer --gap" % (unmeasured, len(payloads)))


if __name__ == "__main__":
    main()
