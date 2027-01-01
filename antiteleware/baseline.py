"""Egress baseline: learn each process's normal third-party peers, then flag a
destination a process has never contacted before.

A brand-new third-party endpoint for a process that has only ever talked to a
known set is a strong novelty signal -- and, combined with sensitive_access or a
capture signal, it's how you catch exfil to freshly-registered infrastructure.
State is a small JSON file so it persists across runs (learn for a while, then
enforce). Logic is pure; only load()/save() touch disk.
"""
from __future__ import annotations

import json


def load(path: str) -> dict:
    try:
        with open(path) as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save(path: str, data: dict) -> None:
    with open(path, "w") as fh:
        json.dump(data, fh, indent=0, sort_keys=True)


def identity(obs: dict) -> str:
    """Stable per-process identity: prefer the executable path over comm."""
    exe = obs.get("exe") or ""
    exe = exe.replace(" (deleted)", "")
    return exe or (obs.get("comm") or "?")


def dest_key(obs: dict) -> str:
    """The peer we key on: hostname if resolved (stable across CDN IP churn),
    else the raw IP."""
    return (obs.get("rem_host") or obs.get("rem_ip") or "").lower()


def _key(ident: str, dest: str) -> str:
    return ident + "\x1f" + dest


def is_known(data: dict, ident: str, dest: str) -> bool:
    return _key(ident, dest) in data.get("pairs", {})


def record(data: dict, ident: str, dest: str, ts: float) -> bool:
    """Record a (process, dest) pair. Returns True if it was new."""
    pairs = data.setdefault("pairs", {})
    k = _key(ident, dest)
    if k in pairs:
        pairs[k]["count"] = pairs[k].get("count", 1) + 1
        pairs[k]["last"] = ts
        return False
    pairs[k] = {"first": ts, "last": ts, "count": 1}
    return True
