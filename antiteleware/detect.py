"""Scoring engine: turn one process observation into a finding.

Pure functions. An *observation* is the dict produced by proc_linux.snapshot()
(or a fixture); a *finding* is the scored, serialisable result the monitor emits.

The thesis of the whole tool is one correlation:

    (reads a person's sensitive data)  AND  (silently ships bytes to a third party)

Either half alone is usually benign. Together, covertly, is teleware.
"""
from __future__ import annotations

from . import classify

# signal -> weight
WEIGHTS = {
    "third_party_egress": 3,
    "sensitive_access": 3,       # only *unexpected* access counts (see below)
    "covert_background": 2,      # no controlling tty -> a daemon, not the user
    "deleted_binary": 3,         # classic fileless / self-deleting malware
    "runs_from_tmp_or_hidden": 2,
    "beaconing": 3,              # regular-interval callbacks = telemetry cadence
    "ai_inference_dest": 1,      # egress to a model endpoint (context, not proof)
    "many_sensitive_categories": 1,
}

# The correlation bonus: this is the pattern we actually exist to catch.
CORRELATION_BONUS = 4

SEVERITY_BANDS = ((9, "critical"), (6, "high"), (4, "medium"), (2, "low"))


def _severity(score: int) -> str:
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "none"


def score_observation(obs: dict, *, allowlist_nets=(), beaconing=False,
                      known_readers=None) -> dict:
    """Score a single observation. Returns a finding dict (severity 'none' too)."""
    comm = obs.get("comm") or ""
    exe = obs.get("exe")
    dest_ip = obs.get("rem_ip", "")
    dest_host = obs.get("rem_host")  # optional reverse-DNS, may be None

    party = classify.classify_destination(dest_ip, allowlist_nets)
    hits = classify.sensitive_hits(obs.get("open_files", []))
    unexpected = classify.unexpected_sensitive(hits, comm, known_readers)

    signals: list[str] = []
    score = 0

    def fire(name):
        nonlocal score
        signals.append(name)
        score += WEIGHTS[name]

    if party == "third_party":
        fire("third_party_egress")
    if unexpected:
        fire("sensitive_access")
        if len({h["category"] for h in unexpected}) >= 2:
            fire("many_sensitive_categories")
    # headless is only interesting when it's reaching *outside* -- LAN daemons
    # with no tty are ordinary and must not generate noise on their own.
    if obs.get("tty_nr", -1) == 0 and party == "third_party":
        fire("covert_background")
    if exe and "(deleted)" in exe:
        fire("deleted_binary")
    elif classify.looks_covert_path(exe):
        fire("runs_from_tmp_or_hidden")
    if beaconing:
        fire("beaconing")
    if classify.is_inference_host(dest_host):
        fire("ai_inference_dest")

    # the signature: covert collection + silent third-party exfil
    if "third_party_egress" in signals and "sensitive_access" in signals:
        signals.append("CORRELATION:exfil_of_sensitive_data")
        score += CORRELATION_BONUS

    return {
        "schema": "anti-teleware/finding/v1",
        "pid": obs.get("pid"),
        "comm": comm,
        "exe": exe,
        "uid": obs.get("uid"),
        "ppid": obs.get("ppid"),
        "cmdline": obs.get("cmdline"),
        "destination": {
            "ip": dest_ip,
            "port": obs.get("rem_port"),
            "host": dest_host,
            "party": party,
        },
        "sensitive_access": unexpected,
        "sensitive_access_allowlisted": [h for h in hits if h not in unexpected],
        "signals": signals,
        "beaconing": beaconing,
        "score": score,
        "severity": _severity(score),
    }


def is_actionable(finding: dict, min_severity: str = "low") -> bool:
    order = ["none", "low", "medium", "high", "critical"]
    return order.index(finding["severity"]) >= order.index(min_severity)
