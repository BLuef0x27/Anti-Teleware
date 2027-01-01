"""Pure, offline-testable classification helpers.

No I/O here: every function takes plain data so it can be unit-tested without
touching /proc or the network. This is the "is this suspicious?" vocabulary the
detector is built on.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable

# --- destination classification -------------------------------------------------

def classify_destination(ip: str, allowlist_nets: Iterable[str] = ()) -> str:
    """Bucket a remote IP. Only ``third_party`` is a candidate exfil target.

    Returns one of: loopback, private, link_local, reserved, allowlisted,
    third_party, unknown.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"

    for net in allowlist_nets:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return "allowlisted"
        except ValueError:
            continue

    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    # NOTE: py3.12's ipaddress marks RFC5737 TEST-NET ranges is_private, so those
    # land in "private" above by design (they never reach "third_party").
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return "reserved"
    return "third_party"


# Hosts that legitimately receive AI-agent telemetry / inference traffic. Egress
# here is still *egress*; we label it so a reviewer can tell apart "an LLM agent
# phoning its model" from "an unknown SaaS collector".
INFERENCE_DOMAINS = (
    "openai.com", "anthropic.com", "openrouter.ai", "googleapis.com",
    "generativelanguage.googleapis.com", "bedrock", "mistral.ai",
    "cohere.ai", "cohere.com", "deepseek.com", "x.ai", "perplexity.ai",
    "huggingface.co", "together.ai", "together.xyz", "groq.com",
)


def is_inference_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) or d in host
               for d in INFERENCE_DOMAINS)


# --- sensitive-data access ------------------------------------------------------

# path-substring -> category. Case-insensitive match against open file paths.
SENSITIVE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"/\.ssh/id_", "ssh_keys"),
    (r"/\.ssh/authorized_keys", "ssh_keys"),
    (r"\.pem$", "private_key"),
    (r"\.key$", "private_key"),
    (r"\.p12$", "private_key"),
    (r"/\.aws/credentials", "cloud_creds"),
    (r"/\.config/gcloud/", "cloud_creds"),
    (r"/\.azure/", "cloud_creds"),
    (r"/\.kube/config", "cloud_creds"),
    # Browser-cred patterns are anchored to a real browser-vendor path segment.
    # Electron/Chromium apps (Discord, Slack, VS Code) keep their OWN Local State /
    # Cookies too; only a recognised BROWSER's store is a credential-theft target,
    # and matching the vendor dir stops those apps self-tripping (confirmed live).
    (r"/(?:google-chrome|chrome|chromium|edge|brave|brave-browser|bravesoftware|opera|vivaldi|yandex)/.*/login data", "browser_creds"),
    (r"/(?:google-chrome|chrome|chromium|edge|brave|brave-browser|bravesoftware|opera|vivaldi|yandex)/.*/local state", "browser_creds"),
    (r"/(?:mozilla|firefox|librewolf|waterfox|thunderbird)/.*/(?:logins\.json|key4\.db|key3\.db|signons\.sqlite)", "browser_creds"),
    (r"/(?:google-chrome|chrome|chromium|edge|brave|brave-browser|bravesoftware|opera|vivaldi|yandex)/.*/(?:network/)?cookies$", "browser_cookies"),
    (r"/(?:mozilla|firefox|librewolf|waterfox)/.*/cookies\.sqlite", "browser_cookies"),
    (r"/\.local/share/keyrings/", "keyring"),
    (r"/login\.keyring", "keyring"),
    (r"/\.gnupg/", "gpg"),
    (r"/\.password-store/", "password_store"),
    (r"/\.env($|\.)", "dotenv"),
    (r"/\.netrc", "dotenv"),
    (r"/\.(bash|zsh)_history", "shell_history"),
    (r"/\.python_history", "shell_history"),
    (r"/etc/shadow", "system_secrets"),
    (r"/etc/gshadow", "system_secrets"),
    (r"/wallet\.dat", "crypto_wallet"),
    (r"/\.electrum/", "crypto_wallet"),
    # live input devices: a process reading these is capturing keystrokes/mouse
    # (a keylogger) unless it is part of the input stack (see known readers).
    (r"/dev/input/event\d+", "input_capture"),
    (r"/dev/input/mice", "input_capture"),
    # --- Windows-specific targets (paths are normalised to '/' before match) ---
    (r"/microsoft/protect/", "dpapi"),              # DPAPI master keys
    (r"/microsoft/credentials/", "windows_creds"),  # Credential Manager
    (r"/microsoft/vault/", "windows_creds"),
    (r"/system32/config/(sam|security|system)", "system_secrets"),
    (r"/ntds\.dit", "ad_database"),
    (r"/\.rdg$", "rdp_creds"),                       # RDCMan stored creds
    # --- macOS-specific targets ---
    (r"/library/keychains/", "keychain"),
    (r"\.keychain(-db)?$", "keychain"),
    (r"/cookies\.binarycookies$", "browser_cookies"),        # Safari
    (r"/containers/com\.apple\.safari/.*cookies", "browser_cookies"),
)

_COMPILED = tuple((re.compile(p, re.IGNORECASE), c) for p, c in SENSITIVE_PATTERNS)


def sensitive_hits(paths: Iterable[str]) -> list[dict]:
    """Return [{path, category}] for every open path that looks sensitive.

    Windows backslashes are normalised to '/' so one pattern set covers both.
    """
    out = []
    for path in paths:
        norm = path.replace("\\", "/")
        for rx, cat in _COMPILED:
            if rx.search(norm):
                out.append({"path": path, "category": cat})
                break
    return out


# Processes allowed to touch a given category without being flagged for *access*
# alone. (They are still flagged if they ALSO exfiltrate -- the correlation is
# what matters.) Keeps the signal honest: ssh reading ~/.ssh is not spyware.
DEFAULT_KNOWN_READERS: dict[str, tuple[str, ...]] = {
    "ssh_keys": ("ssh", "sshd", "ssh-agent", "ssh-add", "scp", "sftp", "git"),
    "private_key": ("ssh", "sshd", "openssl", "nginx", "openvpn", "wg"),
    "cloud_creds": ("aws", "gcloud", "az", "kubectl", "terraform", "boto3"),
    "gpg": ("gpg", "gpg-agent", "gpgconf", "pass"),
    "password_store": ("pass", "gpg"),
    # the legitimate input stack reads /dev/input/* ; anything else is a keylogger
    "input_capture": ("xorg", "x", "xwayland", "gnome-shell", "mutter", "kwin_x11",
                      "kwin_wayland", "sway", "weston", "wayfire", "hyprland",
                      "systemd-logind", "logind", "libinput", "ibus-daemon",
                      "fcitx", "fcitx5", "udevadm", "plymouthd"),
    "keyring": ("gnome-keyring-d", "gnome-keyring", "keyringd"),
    # macOS Keychain: the security subsystem + Safari read it legitimately
    "keychain": ("securityd", "security", "trustd", "keychain", "safari",
                 "loginwindow", "secinitd", "coreauthd"),
    "system_secrets": ("passwd", "sshd", "login", "su", "sudo", "unix_chkpwd"),
    # browsers/mail clients reading their OWN profile is expected -- the #1 FP
    # for this detection (confirmed live against librewolf). A browser is still
    # flagged if it reads SSH keys or cloud creds; only its own store is exempt.
    "browser_creds": ("firefox", "librewolf", "chrome", "chromium",
                      "google-chrome", "brave", "brave-browser", "msedge",
                      "msedgewebview2", "iexplore", "opera", "vivaldi",
                      "thunderbird", "Isolated Web Co", "Web Content",
                      "WebExtensions"),
    "browser_cookies": ("firefox", "librewolf", "chrome", "chromium",
                        "google-chrome", "brave", "brave-browser", "msedge",
                        "msedgewebview2", "iexplore", "opera", "vivaldi",
                        "thunderbird", "safari", "com.apple.safari", "curl",
                        "wget", "Isolated Web Co", "Web Content", "WebExtensions"),
}


def norm_comm(comm: str) -> str:
    """Lowercase a process name and drop a trailing .exe, for matching."""
    comm = (comm or "").lower()
    return comm[:-4] if comm.endswith(".exe") else comm


def _squash(s: str) -> str:
    """Fold a process/reader name for matching: drop spaces/hyphens/dots so a
    macOS app name ("Google Chrome") matches a reader token ("google-chrome")."""
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def unexpected_sensitive(hits: list[dict], comm: str,
                         known_readers: dict | None = None) -> list[dict]:
    """Filter sensitive hits down to those this process has no business reading."""
    known = known_readers if known_readers is not None else DEFAULT_KNOWN_READERS
    cn = _squash(norm_comm(comm))
    out = []
    for h in hits:
        allowed = [_squash(a) for a in known.get(h["category"], ())]
        if not any(cn == a or (a and cn.startswith(a)) for a in allowed):
            out.append(h)
    return out


def looks_covert_path(exe: str | None) -> bool:
    """True if the binary runs from a place malware favours (Linux or Windows)."""
    if not exe:
        return False
    low = exe.lower()
    if "(deleted)" in low:
        return True
    norm = low.replace("\\", "/")
    suspect = (
        "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/",        # Linux
        "/appdata/local/temp/", "/appdata/roaming/temp/",       # Windows
        "/windows/temp/", "/programdata/temp/", "/users/public/",
        "/$recycle.bin/", "c:/temp/", "/perflogs/",
    )
    if any(s in norm for s in suspect):
        return True
    # a hidden directory component, e.g. /home/u/.hidden/x -- but NOT the
    # well-known XDG dotdirs where apps legitimately install.
    benign = {".local", ".cache", ".config", ".var", ".steam", ".mozilla"}
    parts = norm.split("/")
    return any(p.startswith(".") and p not in (".", "..") and p not in benign
               for p in parts[:-1])
