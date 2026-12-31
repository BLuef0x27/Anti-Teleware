"""Tunnel / covert-channel detection (pure).

Covert exfil rarely goes straight out on :443 with a clean label -- it hides in
a tunnel. This module names the tells: tunneling tools, SSH port-forwards, DNS
tunnels, and the reverse-shell pattern where a process's own std streams ARE the
outbound socket.
"""
from __future__ import annotations

import os
import shlex
import sys

_WIN = sys.platform.startswith("win")

# process/command names that exist to move traffic through a tunnel
# (Windows .exe suffixes are stripped before matching, so list bare names)
TUNNEL_TOOLS = {
    "ngrok", "chisel", "cloudflared", "frpc", "frps", "socat", "gost",
    "wstunnel", "stunnel", "stunnel4", "proxychains", "proxychains4",
    "ptunnel", "ssf", "hans", "udptunnel", "sshuttle", "plink", "bore",
}

# tunnels that smuggle data over DNS specifically
DNS_TUNNEL_TOOLS = {"iodine", "iodined", "dnscat2", "dnscat", "dns2tcp", "dnstt"}

# ssh options that turn an ssh session into a tunnel
_SSH_TUNNEL_OPTS = ("-L", "-R", "-D", "-w")


def _argv(cmdline: str) -> list[str]:
    try:
        return shlex.split(cmdline or "", posix=not _WIN)
    except ValueError:
        return (cmdline or "").split()


def _basename(tok: str) -> str:
    # handle both / and \ regardless of host OS, and drop .exe
    base = tok.replace("\\", "/").rsplit("/", 1)[-1].lower().strip('"')
    return base[:-4] if base.endswith(".exe") else base


def tunnel_signals(comm: str, cmdline: str) -> list[str]:
    """Return tunnel-related signal names for a process. Pure, no I/O."""
    comm = _basename(comm or "")
    argv = _argv(cmdline or "")
    names = {comm}
    if argv:
        names.add(_basename(argv[0]))
    rest = [a.lower() for a in argv[1:]]
    sigs: list[str] = []

    if names & DNS_TUNNEL_TOOLS:
        sigs.append("dns_tunnel_tool")
    elif names & TUNNEL_TOOLS:
        sigs.append("tunnel_tool")

    # Windows: `netsh interface portproxy` is a built-in TCP relay
    if "netsh" in names and "portproxy" in rest:
        sigs.append("tunnel_tool")

    # ssh/plink used as a tunnel (forward/reverse/dynamic/tun) -- distinct from
    # a normal interactive session, which has none of these options
    is_ssh = bool({"ssh", "plink"} & names)
    if is_ssh:
        for a in argv[1:]:
            if a in _SSH_TUNNEL_OPTS or any(
                    a.startswith(o) for o in _SSH_TUNNEL_OPTS):
                if "ssh_port_forward" not in sigs:
                    sigs.append("ssh_port_forward")
                break
    return sigs


def is_reverse_shell(std_socket_inodes, outbound_inodes) -> bool:
    """True if the process's stdin/stdout/stderr are an outbound socket.

    This is the canonical reverse-shell shape: /bin/sh wired to a socket that is
    connected out to an attacker. Extremely low false-positive.
    """
    if not std_socket_inodes:
        return False
    return bool(set(std_socket_inodes) & set(outbound_inodes))
