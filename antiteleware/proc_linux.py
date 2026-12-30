"""Read-only host collection via /proc (Linux).

Pure parsers (take a string) are split from the I/O so they can be unit-tested
without a live /proc. Nothing here writes, kills, or modifies anything.
"""
from __future__ import annotations

import os
import socket
import struct

PROC = "/proc"

# TCP states we treat as outbound activity.
_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "08": "CLOSE_WAIT"}


def _hex_to_ipv4(h: str) -> str:
    return ".".join(str(b) for b in reversed(bytes.fromhex(h)))


def _hex_to_ipv6(h: str) -> str:
    words = [h[i:i + 8] for i in range(0, 32, 8)]
    raw = b"".join(struct.pack("<I", int(w, 16)) for w in words)
    return socket.inet_ntop(socket.AF_INET6, raw)


def parse_tcp_table(text: str, ipv6: bool = False) -> list[dict]:
    """Parse the body of /proc/net/tcp or /proc/net/tcp6."""
    conns = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        l_ip_hex, l_port_hex = f[1].split(":")
        r_ip_hex, r_port_hex = f[2].split(":")
        state = _STATES.get(f[3])
        if state is None:
            continue
        conv = _hex_to_ipv6 if ipv6 else _hex_to_ipv4
        conns.append({
            "local_ip": conv(l_ip_hex), "local_port": int(l_port_hex, 16),
            "rem_ip": conv(r_ip_hex), "rem_port": int(r_port_hex, 16),
            "state": state, "inode": f[9],
        })
    return conns


def parse_stat(text: str) -> dict:
    """Parse /proc/<pid>/stat -> ppid, tty_nr (comm may contain ')' and spaces)."""
    rparen = text.rfind(")")
    after = text[rparen + 1:].split()
    # after[0]=state(3) after[1]=ppid(4) ... after[4]=tty_nr(7)
    return {"ppid": int(after[1]), "tty_nr": int(after[4])}


def parse_status_uid(text: str) -> int | None:
    for line in text.splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])  # real uid
    return None


# --- live I/O -------------------------------------------------------------------

def _read(path: str) -> str | None:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except (OSError, PermissionError):
        return None


def read_tcp_tables() -> list[dict]:
    out = []
    for name, v6 in (("tcp", False), ("tcp6", True)):
        txt = _read(f"{PROC}/net/{name}")
        if txt:
            out.extend(parse_tcp_table(txt, ipv6=v6))
    return [c for c in out if c["state"] in ("ESTABLISHED", "SYN_SENT")
            and not c["rem_ip"].startswith(("0.0.0.0", "::"))
            and c["rem_port"] != 0]


def inode_to_pid() -> dict[str, int]:
    """Map socket inode -> owning pid by scanning every /proc/<pid>/fd."""
    mapping: dict[str, int] = {}
    for pid in _pids():
        fd_dir = f"{PROC}/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except (OSError, PermissionError):
            continue
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:["):
                mapping[target[8:-1]] = pid
    return mapping


def _pids() -> list[int]:
    return [int(p) for p in os.listdir(PROC) if p.isdigit()]


def proc_info(pid: int) -> dict:
    base = f"{PROC}/{pid}"
    cmdline = (_read(f"{base}/cmdline") or "").replace("\x00", " ").strip()
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        exe = None
    comm = (_read(f"{base}/comm") or "").strip()
    info = {"pid": pid, "comm": comm, "exe": exe, "cmdline": cmdline,
            "ppid": None, "tty_nr": -1, "uid": None, "open_files": [],
            "std_socket_inodes": []}
    stat = _read(f"{base}/stat")
    if stat:
        try:
            info.update(parse_stat(stat))
        except (ValueError, IndexError):
            pass
    status = _read(f"{base}/status")
    if status:
        info["uid"] = parse_status_uid(status)
    # open regular files (for sensitive-access) + std-stream sockets (for
    # reverse-shell detection): fd 0/1/2 pointing at a socket is the tell.
    fd_dir = f"{base}/fd"
    try:
        for fd in os.listdir(fd_dir):
            try:
                tgt = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if tgt.startswith("/") and not tgt.startswith("/proc/"):
                info["open_files"].append(tgt)
            elif tgt.startswith("socket:[") and fd in ("0", "1", "2"):
                info["std_socket_inodes"].append(tgt[8:-1])
    except (OSError, PermissionError):
        pass
    return info


def snapshot() -> list[dict]:
    """Join live outbound connections to their owning process + open files.

    One observation per (process, remote peer). Needs root/CAP_SYS_PTRACE to see
    inodes for processes you don't own; without it you still get your own.
    """
    conns = read_tcp_tables()
    outbound_inodes = {c["inode"] for c in conns}
    i2p = inode_to_pid()
    cache: dict[int, dict] = {}
    obs = []
    for c in conns:
        pid = i2p.get(c["inode"])
        if pid is None:
            continue
        if pid not in cache:
            cache[pid] = proc_info(pid)
        info = dict(cache[pid])
        info["rem_ip"] = c["rem_ip"]
        info["rem_port"] = c["rem_port"]
        info["state"] = c["state"]
        # reverse shell: this process's std streams are an outbound socket
        info["reverse_shell_fd"] = bool(
            set(info.get("std_socket_inodes", [])) & outbound_inodes)
        obs.append(info)
    return obs
