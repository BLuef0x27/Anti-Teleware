"""Payload-encryption detection (pure).

Covert exfil (and ransomware staging) usually *encrypts or packs the data first*
so it's opaque to DLP and to a human reading the wire. We detect PAYLOAD-level
crypto -- an encryption tool or API applied to the data -- NOT transport TLS,
which every browser/curl uses and is not itself suspicious.
"""
from __future__ import annotations

import os
import shlex
import sys

_WIN = sys.platform.startswith("win")

# CLI tools whose job is to encrypt/pack/encode data at rest (bare names;
# a trailing .exe is stripped before matching)
_CRYPTO_TOOLS = {"gpg", "gpg2", "age", "rage", "ccrypt", "mcrypt", "scrypt",
                 "openssl", "7z", "7za", "7zr", "rclone", "zip",
                 "certutil", "cipher"}


def _argv(cmdline: str) -> list[str]:
    try:
        return shlex.split(cmdline or "", posix=not _WIN)
    except ValueError:
        return (cmdline or "").split()


def _tool_name(tok: str) -> str:
    base = os.path.basename((tok or "").replace("\\", "/")).lower().strip('"')
    return base[:-4] if base.endswith(".exe") else base


def crypto_signals(comm: str, cmdline: str) -> list[str]:
    """Return ['crypto_staging'] if the command encrypts/packs/encodes data.

    Deliberately conservative: a tool is only flagged in its encrypting mode
    (openssl enc, gpg -c, 7z -p, zip -e/-P, rclone crypt, certutil -encode,
    cipher /e).
    """
    argv = _argv(cmdline or "")
    if not argv:
        argv = [comm or ""]
    tool = _tool_name(argv[0]) or _tool_name(comm)
    rest = [a.lower() for a in argv[1:]]

    if tool not in _CRYPTO_TOOLS:
        # also catch "python ... ; openssl enc" style where comm is the tool
        tool = _tool_name(comm)
        if tool not in _CRYPTO_TOOLS:
            return []

    def has(*opts):
        return any(a == o or a.startswith(o) for a in rest for o in opts)

    hit = False
    if tool in ("age", "rage", "ccrypt", "mcrypt", "scrypt"):
        hit = True                                   # these only encrypt
    elif tool == "openssl":
        hit = "enc" in rest or has("-aes", "-chacha")
    elif tool in ("gpg", "gpg2"):
        hit = has("-c", "--symmetric", "-e", "--encrypt")
    elif tool in ("7z", "7za", "7zr"):
        hit = has("-p")                              # password-protected archive
    elif tool == "zip":
        hit = has("-e", "-p", "--encrypt", "--password")
    elif tool == "rclone":
        hit = any("crypt" in a for a in rest)
    elif tool == "certutil":                         # LOLBin encode/decode
        hit = has("-encode", "-decode", "encode", "decode")
    elif tool == "cipher":                           # Windows EFS encrypt
        hit = has("/e", "/encrypt")

    return ["crypto_staging"] if hit else []


# crypto libraries worth noting when LOADED by a process. libssl/libcrypto are
# deliberately excluded -- they back ordinary TLS and are everywhere, so they'd
# bury the signal. These are more specific to at-rest/payload crypto.
CRYPTO_LIBS = ("libsodium", "libgcrypt", "libmbedcrypto", "libnettle",
               "libtomcrypt", "libnacl")


def maps_crypto_libs(maps_text: str) -> list[str]:
    """Which notable crypto libs are mapped into a process. Pure."""
    low = maps_text.lower()
    return sorted({lib for lib in CRYPTO_LIBS if lib in low})
