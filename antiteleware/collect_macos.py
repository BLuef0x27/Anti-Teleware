"""Read-only host collection for macOS.

No /proc on macOS, so this uses lsof + ps (both built in, no install) and emits
the SAME observation dicts as proc_linux.snapshot(), so the entire pure detection
layer (classify/detect/tunnels/crypto/binary_inspect/teleware_sigs) is reused.

  lsof -nP -iTCP -sTCP:ESTABLISHED -Fpcn   -> outbound connections + owning PID
  ps  -axo pid=,ppid=,uid=,tty=,comm=      -> exe path, parent, uid, tty
  ps  -axo pid=,command=                   -> command line
  lsof -nP -p <pids> -Fpftn                -> open regular files (sensitive access)

lsof's -F (field) output is parsed (robust to spaces in app names, e.g. "Google
Chrome"). Parsers are pure (take captured text) so they unit-test without macOS.
Reverse-shell-FD detection is not done here (no cheap inode join like Linux); on
macOS that shape is inferred from cmdline/binary heuristics, as on Windows.
"""
from __future__ import annotations

import os
import subprocess


def _run(args: list[str]) -> str | None:
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode in (0, 1) else None  # lsof exits 1 on partial


def _split_hostport(name: str) -> tuple[str, int]:
    """'1.2.3.4:443' or '[2606:4700::1]:443' -> (ip, port)."""
    host, _, port = name.rpartition(":")
    host = host.strip("[]")
    return host, int(port) if port.isdigit() else 0


def parse_conns(text: str) -> list[dict]:
    """Parse `lsof ... -Fpcn` (established TCP) -> [{pid, comm, rem_ip, rem_port}]."""
    conns, pid, comm = [], None, ""
    for line in (text or "").splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            pid = int(val) if val.isdigit() else None
            comm = ""
        elif tag == "c":
            comm = val
        elif tag == "n" and "->" in val and pid is not None:
            rem = val.split("->", 1)[1]
            ip, port = _split_hostport(rem)
            if ip and port and not ip.startswith(("0.0.0.0", "*")):
                conns.append({"pid": pid, "comm": comm,
                              "rem_ip": ip, "rem_port": port, "state": "ESTABLISHED"})
    return conns


def parse_open_files(text: str) -> dict[int, list[str]]:
    """Parse `lsof -p <pids> -Fpftn` -> {pid: [regular-file paths]}."""
    out: dict[int, list[str]] = {}
    pid, ftype = None, ""
    for line in (text or "").splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            pid = int(val) if val.isdigit() else None
        elif tag == "t":
            ftype = val
        elif tag == "n" and pid is not None and ftype == "REG" and val.startswith("/"):
            out.setdefault(pid, [])
            if val not in out[pid]:
                out[pid].append(val)
    return out


def parse_ps_comm(text: str) -> dict[int, dict]:
    """Parse `ps -axo pid=,ppid=,uid=,tty=,comm=` (comm last = full exe path)."""
    info: dict[int, dict] = {}
    for line in (text or "").splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5 or not parts[0].isdigit():
            continue
        pid, ppid, uid, tty, comm = parts
        info[int(pid)] = {
            "ppid": int(ppid) if ppid.isdigit() else None,
            "uid": int(uid) if uid.isdigit() else None,
            "tty_nr": 0 if tty in ("??", "?", "-", "") else -1,  # no controlling tty
            "exe": comm,
        }
    return info


def parse_ps_cmd(text: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for line in (text or "").splitlines():
        pid, _, cmd = line.strip().partition(" ")
        if pid.isdigit():
            out[int(pid)] = cmd.strip()
    return out


def snapshot() -> list[dict]:
    conns = parse_conns(_run([
        "lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn"]) or "")
    if not conns:
        return []
    pids = sorted({c["pid"] for c in conns})
    info = parse_ps_comm(_run(["ps", "-axo", "pid=,ppid=,uid=,tty=,comm="]) or "")
    cmds = parse_ps_cmd(_run(["ps", "-axo", "pid=,command="]) or "")
    files = parse_open_files(_run(
        ["lsof", "-nP", "-p", ",".join(str(p) for p in pids), "-Fpftn"]) or "")
    obs = []
    for c in conns:
        pid = c["pid"]
        i = info.get(pid, {})
        exe = i.get("exe", "")
        obs.append({
            "pid": pid,
            "comm": os.path.basename(exe) if exe else c["comm"],
            "exe": exe or None,
            "cmdline": cmds.get(pid, ""),
            "ppid": i.get("ppid"),
            "uid": i.get("uid"),
            "tty_nr": i.get("tty_nr", -1),
            "open_files": files.get(pid, []),
            "std_socket_inodes": [],
            "reverse_shell_fd": False,
            "rem_ip": c["rem_ip"],
            "rem_port": c["rem_port"],
            "state": c["state"],
        })
    return obs
