"""Output formats: render a finding for a SIEM or a SOC pipeline. Pure.

- ecs     : Elastic Common Schema alert document (ndjson-ready)
- cef     : ArcSight/Syslog Common Event Format line
- vantage : a vantage-soc `analyst.schema.Alert` dict (rule_id, severity,
            data_type, entities[ip/domain/account], window, title, description,
            mitre, matched_docs) -- so the detector feeds that analyst directly.

MITRE ATT&CK technique IDs are mapped per signal so ECS `threat.technique` and
the vantage Alert `mitre` list are populated.
"""
from __future__ import annotations

# signal -> ATT&CK technique id(s)
ATTACK = {
    "third_party_egress": ["T1048"],            # Exfil Over Alternative Protocol
    "script_exfil_api": ["T1041"],              # Exfil Over C2 Channel
    "sensitive_access": ["T1005", "T1552"],     # Data from Local System / Unsecured Creds
    "input_capture": ["T1056.001"],             # Keylogging
    "capture_api": ["T1056", "T1113", "T1115"], # Input/Screen/Clipboard Capture
    "beaconing": ["T1071"],                     # Application Layer Protocol
    "binary_calls_home": ["T1071"],
    "tunnel_tool": ["T1572"],                   # Protocol Tunneling
    "ssh_port_forward": ["T1572"],
    "dns_tunnel_tool": ["T1572", "T1071.004"],  # + DNS
    "reverse_shell_fds": ["T1059"],             # Command & Scripting Interpreter
    "crypto_staging": ["T1560"],                # Archive Collected Data
    "encrypts_before_exfil": ["T1560"],
    "packed_binary": ["T1027.002"],             # Software Packing
    "runs_from_tmp_or_hidden": ["T1564"],       # Hide Artifacts
    "deleted_binary": ["T1070.004"],            # File Deletion
    "known_teleware_artifact": ["T1005", "T1041"],
}

_SEV_ECS = {"critical": 99, "high": 73, "medium": 47, "low": 21, "none": 1}
_SEV_CEF = {"critical": 10, "high": 8, "medium": 5, "low": 3, "none": 1}


def techniques(finding: dict) -> list[str]:
    out = set()
    for s in finding.get("signals", []):
        out.update(ATTACK.get(s, []))
    return sorted(out)


def rule_id(finding: dict) -> str:
    """The most specific thing this finding tripped -> a stable rule id."""
    corr = [s for s in finding.get("signals", []) if s.startswith("CORRELATION:")]
    top = corr[0].split(":", 1)[1] if corr else (
        finding.get("signals") or ["finding"])[0]
    return "anti-teleware." + top


def _title(f: dict) -> str:
    d = f.get("destination", {})
    return (f"{f.get('severity', '?')}: {f.get('comm') or 'process'} "
            f"-> {d.get('ip', '?')}:{d.get('port', '?')} ({d.get('party', '?')})")


def to_ecs(finding: dict) -> dict:
    d = finding.get("destination", {})
    tech = techniques(finding)
    doc = {
        "@timestamp": finding.get("observed_at"),
        "event": {"kind": "alert", "category": ["intrusion_detection"],
                  "type": ["info"], "severity": _SEV_ECS.get(finding.get("severity"), 1),
                  "provider": "anti-teleware", "risk_score": finding.get("score")},
        "rule": {"name": rule_id(finding)},
        "message": _title(finding),
        "tags": list(finding.get("signals", [])),
        "process": {"pid": finding.get("pid"), "name": finding.get("comm"),
                    "executable": finding.get("exe"),
                    "parent": {"pid": finding.get("ppid")}},
        "user": {"id": finding.get("uid")},
        "destination": {"ip": d.get("ip"), "port": d.get("port"),
                        "domain": d.get("host"), "registered_domain": d.get("host")},
        "anti_teleware": {"severity": finding.get("severity"),
                          "sensitive_access": finding.get("sensitive_access"),
                          "binary_inspection": finding.get("binary_inspection")},
    }
    if tech:
        doc["threat"] = {"technique": [{"id": t} for t in tech]}
    return doc


def to_cef(finding: dict, version: str | None = None) -> str:
    if version is None:
        from . import __version__ as version
    d = finding.get("destination", {})
    hdr = "|".join(["CEF:0", "Anti-Teleware", "anti-teleware", version,
                    rule_id(finding), _title(finding).replace("|", "/"),
                    str(_SEV_CEF.get(finding.get("severity"), 1))])
    ext = {
        "dvchost": "", "spid": finding.get("pid"), "sproc": finding.get("comm"),
        "dst": d.get("ip"), "dpt": d.get("port"), "dhost": d.get("host") or "",
        "cs1Label": "signals", "cs1": ",".join(finding.get("signals", [])),
        "cs2Label": "mitre", "cs2": ",".join(techniques(finding)),
        "cn1Label": "score", "cn1": finding.get("score"),
        "rt": finding.get("observed_at") or "",
    }
    pairs = " ".join(f"{k}={v}" for k, v in ext.items()
                     if v is not None and v != "")
    return hdr + "|" + pairs


def to_vantage_alert(finding: dict) -> dict:
    """Emit a vantage-soc analyst.schema.Alert dict. Entity types are limited to
    ip/user/account/domain, so the process is carried in matched_docs."""
    d = finding.get("destination", {})
    ts = finding.get("observed_at")
    entities = []
    if d.get("ip"):
        entities.append({"type": "ip", "value": d["ip"]})
    if d.get("host"):
        entities.append({"type": "domain", "value": d["host"]})
    if finding.get("uid") is not None:
        entities.append({"type": "account", "value": str(finding["uid"])})
    return {
        "rule_id": rule_id(finding),
        "severity": finding.get("severity", "low"),
        "data_type": "anti-teleware-finding",
        "entities": entities,
        "window": {"start": ts, "end": ts},
        "title": _title(finding),
        "description": "signals: " + ", ".join(finding.get("signals", [])),
        "mitre": techniques(finding),
        "matched_docs": [finding],
    }


FORMATTERS = {"ecs": to_ecs, "cef": to_cef, "vantage": to_vantage_alert}
