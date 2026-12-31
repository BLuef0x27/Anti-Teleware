"""Read-only host collection for Windows 10/11.

Produces the SAME observation dicts as proc_linux.snapshot(), so the entire pure
detection layer (classify/detect/tunnels/crypto/binary_inspect) is reused
unchanged. Collection uses built-in PowerShell cmdlets only -- no third-party
deps, no agent install:

  Get-NetTCPConnection   -> outbound connections + owning PID
  Get-CimInstance Win32_Process -> name, exe path, command line, parent, session

The PowerShell call is isolated from the pure `parse_snapshot()` so the parser is
unit-testable on any OS with a captured-JSON fixture.
"""
from __future__ import annotations

import json
import subprocess

# One round-trip: emit both tables as compact JSON.
_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$conns = Get-NetTCPConnection -State Established,SynSent |
    Select-Object OwningProcess,State,RemoteAddress,RemotePort,LocalAddress,LocalPort
$procs = Get-CimInstance Win32_Process |
    Select-Object ProcessId,Name,ExecutablePath,CommandLine,ParentProcessId,SessionId
[pscustomobject]@{ conns = @($conns); procs = @($procs) } |
    ConvertTo-Json -Depth 4 -Compress
"""

# openfiles.exe / handle.exe would add open-handle visibility; neither is present
# by default, so sensitive-file access is best-effort on Windows (see docs).


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _clean_ip(addr: str | None) -> str:
    if not addr:
        return ""
    addr = str(addr).split("%")[0]          # strip IPv6 zone index
    if addr.startswith("::ffff:"):          # IPv4-mapped IPv6
        addr = addr[7:]
    return addr


def parse_snapshot(data: dict) -> list[dict]:
    """Turn the PowerShell JSON into observations. Pure (no I/O)."""
    procs = {}
    for p in _as_list(data.get("procs")):
        pid = p.get("ProcessId")
        if pid is not None:
            procs[int(pid)] = p

    obs = []
    for c in _as_list(data.get("conns")):
        pid = c.get("OwningProcess")
        if pid is None:
            continue
        pid = int(pid)
        rem_ip = _clean_ip(c.get("RemoteAddress"))
        if not rem_ip or rem_ip.startswith(("0.0.0.0", "::")):
            continue
        p = procs.get(pid, {})
        session = p.get("SessionId")
        obs.append({
            "pid": pid,
            "comm": p.get("Name") or "",
            "exe": p.get("ExecutablePath"),
            "cmdline": p.get("CommandLine") or "",
            "ppid": p.get("ParentProcessId"),
            "uid": None,                       # owner lookup is slow; omitted
            # session 0 = non-interactive services: the Windows analogue of
            # "no controlling tty", reused by detect.covert_background
            "tty_nr": 0 if session == 0 else -1,
            "open_files": [],                  # best-effort; no handle enum by default
            "std_socket_inodes": [],
            "reverse_shell_fd": False,         # N/A on Windows (cmdline/binary heuristics instead)
            "rem_ip": rem_ip,
            "rem_port": int(c.get("RemotePort") or 0),
            "state": str(c.get("State") or ""),
        })
    return obs


def snapshot() -> list[dict]:
    """Live Windows collection via PowerShell. Read-only."""
    for shell in ("powershell", "pwsh"):
        try:
            out = subprocess.run(
                [shell, "-NoProfile", "-NonInteractive", "-Command", _PS],
                capture_output=True, text=True, timeout=60)
        except (FileNotFoundError, OSError):
            continue
        if out.returncode == 0 and out.stdout.strip():
            try:
                return parse_snapshot(json.loads(out.stdout))
            except json.JSONDecodeError:
                return []
    return []
