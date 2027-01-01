"""auditd open-event feed (Linux) — closes the read-then-close blind spot.

The /proc FD snapshot only sees files a process holds open AT poll time, so a
process that reads ~/.ssh/id_ed25519 and closes it between samples is missed.
The Linux audit subsystem records every open, so if a watch rule is in place we
can see that the read happened and attribute it to the PID even after the fd is
gone. This module consumes those events (read-only); it does not configure audit.

Enable coverage with a watch rule, e.g.:
    auditctl -w /home/  -p r -k anti_teleware_sensitive   # (scope to creds dirs)
or drop detections/auditd/anti-teleware.rules into /etc/audit/rules.d/.

The parser is pure (takes log text) so it is unit-tested without a live auditd.
"""
from __future__ import annotations

import re
import time

from . import classify

AUDIT_LOG = "/var/log/audit/audit.log"

# open/openat/openat2 on x86_64 (numbers) or names (ausearch -i interpreted)
_OPEN_SYSCALLS = {"2", "257", "437", "open", "openat", "openat2"}
_EVENT_ID = re.compile(r"audit\((\d+(?:\.\d+)?):(\d+)\)")
_FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _unq(v: str) -> str:
    return v[1:-1] if len(v) >= 2 and v[0] == '"' and v[-1] == '"' else v


def _decode_name(v: str) -> str:
    """PATH name= is quoted, or hex-encoded when it has odd chars."""
    if v.startswith('"'):
        return _unq(v)
    if len(v) >= 2 and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "replace")
        except ValueError:
            return v
    return v


def parse_sensitive_opens(text: str, known_readers=None) -> list[dict]:
    """Parse audit log text -> [{ts, serial, pid, comm, exe, path, category}].

    Only successful open* syscalls whose PATH is sensitive (and not an allowlisted
    reader for that category) are returned. Pure; no I/O.
    """
    events: dict[str, dict] = {}
    for line in text.splitlines():
        eid = _EVENT_ID.search(line)
        if not eid:
            continue
        key = eid.group(1) + ":" + eid.group(2)
        fields = {k: v for k, v in _FIELD.findall(line)}
        ev = events.setdefault(key, {"ts": float(eid.group(1)),
                                     "serial": eid.group(2), "paths": []})
        if line.startswith("type=SYSCALL") or fields.get("syscall"):
            if fields.get("syscall") and _unq(fields["syscall"]) in _OPEN_SYSCALLS:
                ev["syscall_ok"] = (fields.get("success", '"yes"').strip('"') == "yes")
                ev["pid"] = _unq(fields.get("pid", ""))
                ev["comm"] = _unq(fields.get("comm", ""))
                ev["exe"] = _unq(fields.get("exe", ""))
        if "name" in fields and (line.startswith("type=PATH") or "item=" in line):
            ev["paths"].append(_decode_name(fields["name"]))

    out = []
    for ev in events.values():
        if not ev.get("syscall_ok"):
            continue
        comm = ev.get("comm", "")
        for hit in classify.sensitive_hits(ev["paths"]):
            if classify.unexpected_sensitive([hit], comm, known_readers):
                out.append({"ts": ev["ts"], "serial": ev["serial"],
                            "pid": int(ev["pid"]) if ev.get("pid", "").isdigit() else None,
                            "comm": comm, "exe": ev.get("exe", ""),
                            "path": hit["path"], "category": hit["category"]})
    return out


def _tail(path: str, max_bytes: int) -> str | None:
    try:
        with open(path, "rb") as fh:
            try:
                fh.seek(-max_bytes, 2)
            except OSError:
                fh.seek(0)
            return fh.read().decode("utf-8", "replace")
    except (OSError, PermissionError):
        return None


def recent_opens_by_pid(window_seconds: float = 300.0, *, path: str = AUDIT_LOG,
                        now: float | None = None, known_readers=None,
                        text: str | None = None,
                        max_bytes: int = 1_048_576) -> dict[int, list[str]]:
    """Map pid -> sensitive paths it opened within the window (read-only).

    Returns {} when the audit log is unreadable (no root / no auditd), so the
    caller degrades to FD-snapshot-only rather than failing.
    """
    now = time.time() if now is None else now
    if text is None:
        text = _tail(path, max_bytes)
    if not text:
        return {}
    cutoff = now - abs(window_seconds)
    by_pid: dict[int, list[str]] = {}
    for ev in parse_sensitive_opens(text, known_readers):
        if ev["pid"] is None or ev["ts"] < cutoff:
            continue
        by_pid.setdefault(ev["pid"], [])
        if ev["path"] not in by_pid[ev["pid"]]:
            by_pid[ev["pid"]].append(ev["path"])
    return by_pid
