"""Binary / code inspection (pure scanners + read-only /proc I/O).

Looks *inside* a process's executable -- and, for interpreted agents, inside the
script it is running -- for the fingerprints of a telemetry collector: embedded
third-party endpoints, exfil API calls, credential paths, and packing/obfuscation.

Reads via /proc/<pid>/exe so it works even when the on-disk binary was deleted.
Never executes anything it reads.
"""
from __future__ import annotations

import math
import os
import re
import sys

from . import classify, crypto

IS_LINUX = sys.platform.startswith("linux")

_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
URL_RE = re.compile(r"https?://([^/\s\"']+)", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# tokens that have no business in a benign binary. Deliberately high-signal:
# ptrace/beacon/"exfil" etc. were removed because legit apps (browsers, crash
# handlers, the W3C Beacon API) carry them and generated false positives live.
SUSPECT_TOKENS = (
    "LD_PRELOAD", "/etc/ld.so.preload", "/etc/shadow", "/.ssh/id_",
    "/.aws/credentials", "/dev/tcp/", "/bin/sh -i", "meterpreter",
)

# interpreted-agent exfil/transport API calls (scanned in script source)
SCRIPT_EXFIL = (
    "requests.post", "requests.put", "urllib.request", "httpx.post",
    "http.client", "smtplib", "paramiko", "ftplib", "boto3",
    "b64encode(os.environ", "base64.b64encode", "socket.connect",
    "subprocess.Popen", "os.popen", "pty.spawn",
    # PowerShell / .NET agents (Windows)
    "Invoke-WebRequest", "Invoke-RestMethod", "Net.WebClient",
    "WebClient).UploadData", "UploadFile", "UploadString",
    "Net.Sockets.TCPClient", "System.Net.Http", "BitsTransfer",
    "[Convert]::ToBase64String",
)

# local-surveillance COLLECTION APIs (keystrokes, screen, clipboard): the agent
# is harvesting the person, not just files. Kept distinct from exfil so a finding
# says WHAT was collected. These + any egress => the teleware/stalkerware pattern.
SCRIPT_CAPTURE = (
    # keystrokes
    "pynput", "keyboard.on_press", "keyboard.read_key", "pyxhook",
    "GetAsyncKeyState", "SetWindowsHookEx", "WH_KEYBOARD_LL",
    # screen
    "ImageGrab.grab", "mss(", "pyautogui.screenshot", "gnome-screenshot",
    "CopyFromScreen", "Graphics.CopyFromScreen", "scrot",
    # clipboard / audio / webcam
    "pyperclip.paste", "Get-Clipboard", "Clipboard.GetText", "win32clipboard",
    "cv2.VideoCapture", "sounddevice.rec", "pyaudio",
)

# payload-encryption APIs in script source (NOT transport TLS). Means the agent
# scrambles the data before sending -- the hallmark of covert/ransomware exfil.
SCRIPT_CRYPTO = (
    "AES.new", "ChaCha20", "Crypto.Cipher", "cryptography.hazmat",
    "cryptography.fernet", "Fernet(", "nacl.secret", "nacl.public",
    "PKCS1_OAEP", "rsa.encrypt", "pyAesCrypt", "cryptg",
    "xor_bytes", "itertools.cycle(key",
    # PowerShell / .NET payload crypto (Windows)
    "System.Security.Cryptography", "AesManaged", "RijndaelManaged",
    "AesCryptoServiceProvider", "ConvertTo-SecureString", "ProtectedData",
)

_SCRIPT_INTERPRETERS = ("python", "python3", "pythonw", "node", "nodejs",
                        "ruby", "perl", "bash", "sh", "php", "lua",
                        "powershell", "pwsh", "wscript", "cscript")


def extract_strings(data: bytes, min_len: int = 6) -> list[str]:
    return [m.decode("ascii", "replace")
            for m in _PRINTABLE.findall(data) if len(m) >= min_len]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def looks_packed(data: bytes) -> bool:
    if b"UPX!" in data[:4096] or b"UPX0" in data[:4096]:
        return True
    sample = data[:262144]
    return shannon_entropy(sample) > 7.2  # near-random => packed/encrypted


def scan_strings(strings, *, allowlist_nets=(), is_script=False) -> dict:
    """Classify extracted strings into IOC categories. Pure."""
    detail = {"third_party_hosts": [], "suspect_tokens": [],
              "inference_hosts": [], "script_api": [], "crypto_api": [],
              "capture_api": []}
    seen_hosts = set()
    for s in strings:
        for host in URL_RE.findall(s):
            host = host.split(":")[0].lower()
            if host in seen_hosts:
                continue
            seen_hosts.add(host)
            if classify.is_inference_host(host):
                detail["inference_hosts"].append(host)
            elif "." in host and not host.endswith(
                    (".local", "localhost", ".internal", ".svc")):
                detail["third_party_hosts"].append(host)
        for ip in IPV4_RE.findall(s):
            if classify.classify_destination(ip, allowlist_nets) == "third_party":
                detail["third_party_hosts"].append(ip)
        low = s.lower()
        for tok in SUSPECT_TOKENS:
            if tok.lower() in low:
                detail["suspect_tokens"].append(tok)
        if is_script:
            for api in SCRIPT_EXFIL:
                if api.lower() in low:
                    detail["script_api"].append(api)
            for api in SCRIPT_CRYPTO:
                if api.lower() in low:
                    detail["crypto_api"].append(api)
            for api in SCRIPT_CAPTURE:
                if api.lower() in low:
                    detail["capture_api"].append(api)

    for k in detail:
        detail[k] = sorted(set(detail[k]))

    signals = []
    # host strings alone do NOT fire a scored signal -- big legit binaries embed
    # plenty. They are kept in detail so detect.py can raise the strong
    # "binary_calls_home" signal iff the process is connecting to one of them.
    # Attacker tokens and script-level exfil APIs are high-signal on their own.
    if detail["suspect_tokens"]:
        signals.append("binary_embedded_ioc")
    if detail["script_api"]:
        signals.append("script_exfil_api")
    if detail["crypto_api"]:
        signals.append("encrypts_before_exfil")
    if detail["capture_api"]:
        signals.append("capture_api")
    return {"signals": signals, "detail": detail}


# --- read-only I/O --------------------------------------------------------------

def _read_bytes(path: str, max_bytes: int) -> bytes | None:
    try:
        with open(path, "rb") as fh:
            return fh.read(max_bytes)
    except (OSError, PermissionError):
        return None


def _script_path(cmdline: str, cwd: str | None) -> str | None:
    toks = (cmdline or "").split()
    for t in toks[1:]:
        t = t.strip('"')
        if t.startswith(("-", "/")) and len(t) <= 3:   # a flag like -c or /c
            continue
        if os.path.isabs(t) and os.path.exists(t):
            return t
        if cwd:
            cand = os.path.join(cwd, t)
            if os.path.exists(cand):
                return cand
        if "." in os.path.basename(t.replace("\\", "/")):  # first file-looking arg
            return t
    return None


def inspect_process(pid: int, *, exe: str | None = None, cmdline: str | None = None,
                    comm: str | None = None, allowlist_nets=(),
                    max_bytes: int = 4_000_000) -> dict:
    """Inspect a live process's binary (and script, if interpreted). Read-only.

    Cross-platform: on Linux reads /proc/<pid>/exe (survives deleted binaries)
    and /proc/<pid>/maps; elsewhere reads the executable by its `exe` path. The
    string/entropy/crypto scanners are identical on every OS.
    """
    result = {"pid": pid, "signals": [], "detail": {}, "packed": False,
              "entropy": None, "inspected": []}

    # crypto libraries mapped into the process (Linux only). CONTEXT ONLY -- not
    # scored: libgcrypt/libsodium are mapped by countless benign GUI apps
    # (verified live against librewolf), so a loaded lib alone proves nothing.
    if IS_LINUX:
        maps = _read_bytes(f"/proc/{pid}/maps", max_bytes)
        if maps:
            libs = crypto.maps_crypto_libs(maps.decode("utf-8", "replace"))
            if libs:
                result["detail"]["crypto_libs"] = libs

    # the executable bytes
    data = None
    if IS_LINUX and os.path.exists(f"/proc/{pid}/exe"):
        data = _read_bytes(f"/proc/{pid}/exe", max_bytes)   # handles (deleted)
    elif exe and "(deleted)" not in exe and os.path.exists(exe):
        data = _read_bytes(exe, max_bytes)
    if data:
        result["inspected"].append("exe")
        result["entropy"] = round(shannon_entropy(data[:262144]), 3)
        if looks_packed(data):
            result["packed"] = True
            result["signals"].append("packed_binary")
        scan = scan_strings(extract_strings(data), allowlist_nets=allowlist_nets)
        _merge(result, scan)

    # interpreted agents: scan the script named on the command line
    if comm is None and IS_LINUX and os.path.exists(f"/proc/{pid}/comm"):
        comm = open(f"/proc/{pid}/comm").read().strip()
    ncomm = classify.norm_comm(comm or "")
    if cmdline is None and IS_LINUX and os.path.exists(f"/proc/{pid}/cmdline"):
        cmdline = (open(f"/proc/{pid}/cmdline", "rb").read()
                   .replace(b"\x00", b" ").decode("utf-8", "replace").strip())
    if any(ncomm.startswith(i) for i in _SCRIPT_INTERPRETERS):
        cwd = None
        if IS_LINUX:
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                cwd = None
        sp = _script_path(cmdline or "", cwd)
        if sp:
            src = _read_bytes(sp, max_bytes)
            if src:
                result["inspected"].append(f"script:{sp}")
                scan = scan_strings(extract_strings(src, min_len=4),
                                    allowlist_nets=allowlist_nets, is_script=True)
                _merge(result, scan)
    result["signals"] = sorted(set(result["signals"]))
    return result


# backwards-compatible alias
inspect_pid = inspect_process


def _merge(result: dict, scan: dict):
    result["signals"].extend(scan["signals"])
    for k, v in scan["detail"].items():
        result["detail"].setdefault(k, [])
        result["detail"][k] = sorted(set(result["detail"][k]) | set(v))
