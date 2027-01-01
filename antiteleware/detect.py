"""Scoring engine: turn one process observation into a finding.

Pure functions. An *observation* is the dict produced by proc_linux.snapshot()
(or a fixture); a *finding* is the scored, serialisable result the monitor emits.

The thesis of the whole tool is one correlation:

    (reads a person's sensitive data)  AND  (silently ships bytes to a third party)

Either half alone is usually benign. Together, covertly, is teleware.
"""
from __future__ import annotations

from . import classify, crypto, teleware_sigs, tunnels

# signal -> weight
WEIGHTS = {
    "third_party_egress": 3,
    "sensitive_access": 3,       # only *unexpected* access counts (see below)
    "covert_background": 2,      # no controlling tty -> a daemon, not the user
    "deleted_binary": 3,         # classic fileless / self-deleting malware
    "runs_from_tmp_or_hidden": 2,
    "beaconing": 3,              # regular-interval callbacks = telemetry cadence
    "ai_inference_dest": 1,      # egress to a model endpoint (context, not proof)
    "many_sensitive_categories": 1,
    "new_destination": 2,        # a third-party peer this process has never used
    # --- local surveillance collection (harvesting the person, not just files) ---
    "input_capture": 3,          # reads /dev/input/event* = keylogger (non-input-stack)
    "capture_api": 3,            # keystroke/screen/clipboard/webcam API in script
    "known_teleware_artifact": 4,  # named IOC of a reported teleware module
    # --- tunnels / covert channels ---
    "tunnel_tool": 3,            # ngrok/chisel/socat/cloudflared/...
    "ssh_port_forward": 3,       # ssh -L/-R/-D/-w
    "dns_tunnel_tool": 3,        # iodine/dnscat2/...
    "reverse_shell_fds": 4,      # std streams ARE the outbound socket
    # --- binary / code inspection ---
    "binary_embedded_ioc": 3,    # attacker token baked into the binary
    "binary_calls_home": 3,      # binary embeds the very host it's talking to
    "script_exfil_api": 3,       # interpreted agent calls requests.post/smtplib/...
    "packed_binary": 2,          # UPX / near-random entropy = hidden code
    # --- payload encryption (data scrambled before it leaves) ---
    "crypto_staging": 3,         # openssl enc / gpg -c / 7z -p / age / rclone crypt
    "encrypts_before_exfil": 3,  # AES/ChaCha/Fernet/nacl API in script source
    # NB: a merely-mapped crypto lib (libgcrypt/libsodium) is context only, not
    # scored -- too many benign apps load one. See binary_inspect.inspect_pid.
}

# The correlation bonus: this is the pattern we actually exist to catch.
CORRELATION_BONUS = 4

SEVERITY_BANDS = ((9, "critical"), (6, "high"), (4, "medium"), (2, "low"))


def _severity(score: int) -> str:
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "none"


def score_observation(obs: dict, *, allowlist_nets=(), beaconing=False,
                      known_readers=None, binary_report=None,
                      new_destination=False) -> dict:
    """Score a single observation. Returns a finding dict (severity 'none' too).

    binary_report: optional dict from binary_inspect.inspect_pid(); its signals
    (binary_embedded_ioc / script_exfil_api / packed_binary) are folded in.
    """
    comm = obs.get("comm") or ""
    exe = obs.get("exe")
    dest_ip = obs.get("rem_ip", "")
    dest_host = obs.get("rem_host")  # optional reverse-DNS, may be None

    party = classify.classify_destination(dest_ip, allowlist_nets)
    hits = classify.sensitive_hits(obs.get("open_files", []))
    unexpected = classify.unexpected_sensitive(hits, comm, known_readers)

    signals: list[str] = []
    score = 0

    def fire(name):
        nonlocal score
        signals.append(name)
        score += WEIGHTS[name]

    if party == "third_party":
        fire("third_party_egress")
    if unexpected:
        fire("sensitive_access")
        if len({h["category"] for h in unexpected}) >= 2:
            fire("many_sensitive_categories")
        # reading live input devices (and not being the input stack) = keylogger
        if any(h["category"] == "input_capture" for h in unexpected):
            fire("input_capture")

    # named IOC of a publicly-reported teleware module among the open files
    artifacts = teleware_sigs.artifact_hits(obs.get("open_files", []))
    if artifacts:
        fire("known_teleware_artifact")
    # headless is only interesting when it's reaching *outside* -- LAN daemons
    # with no tty are ordinary and must not generate noise on their own.
    if obs.get("tty_nr", -1) == 0 and party == "third_party":
        fire("covert_background")
    if exe and "(deleted)" in exe:
        fire("deleted_binary")
    elif classify.looks_covert_path(exe):
        fire("runs_from_tmp_or_hidden")
    if beaconing:
        fire("beaconing")
    if classify.is_inference_host(dest_host):
        fire("ai_inference_dest")

    # tunnels / covert channels
    for s in tunnels.tunnel_signals(comm, obs.get("cmdline", "")):
        fire(s)
    if obs.get("reverse_shell_fd"):
        fire("reverse_shell_fds")

    # payload encryption via a crypto CLI on the command line
    for s in crypto.crypto_signals(comm, obs.get("cmdline", "")):
        fire(s)

    # binary / code inspection (folded in if a report was attached)
    bin_detail = None
    if binary_report:
        bin_detail = binary_report.get("detail")
        for s in binary_report.get("signals", []):
            if s in WEIGHTS and s not in signals:
                fire(s)
        # the strong, low-FP host signal: the binary embeds the exact endpoint
        # it is currently connected to (a baked-in collector / C2)
        embedded = set((bin_detail or {}).get("third_party_hosts", [])) | \
            set((bin_detail or {}).get("inference_hosts", []))
        if (dest_ip in embedded or (dest_host and dest_host in embedded)) \
                and "binary_calls_home" not in signals:
            fire("binary_calls_home")

    # a never-before-seen third-party peer is only interesting when the process
    # is ALSO collecting something -- otherwise it's just a browser hitting a new
    # CDN IP. Gated on a collection signal to avoid egress/IP-churn noise.
    _collection = {"sensitive_access", "input_capture", "capture_api",
                   "known_teleware_artifact"}
    if (new_destination and party == "third_party"
            and _collection.intersection(signals)):
        fire("new_destination")

    # the signature: covert collection + silent third-party exfil
    if "third_party_egress" in signals and "sensitive_access" in signals:
        signals.append("CORRELATION:exfil_of_sensitive_data")
        score += CORRELATION_BONUS
    # a covert channel carrying sensitive data is the same crime, tunneled
    _tunnel_like = {"tunnel_tool", "dns_tunnel_tool", "ssh_port_forward",
                    "reverse_shell_fds"}
    if _tunnel_like.intersection(signals) and "sensitive_access" in signals:
        signals.append("CORRELATION:tunneled_exfil")
        score += CORRELATION_BONUS
    # data encrypted/packed, the person's data was read, AND it's leaving: the
    # hallmark of covert exfil (and ransomware staging) -- you can't read it on
    # the wire. Gated on sensitive_access so legit encrypted backups don't trip.
    _crypto = {"crypto_staging", "encrypts_before_exfil"}
    _leaving = {"third_party_egress", "reverse_shell_fds"} | _tunnel_like
    if (_crypto.intersection(signals) and _leaving.intersection(signals)
            and "sensitive_access" in signals):
        signals.append("CORRELATION:encrypted_exfil")
        score += CORRELATION_BONUS
    # the person is being harvested (keystrokes/screen/clipboard/webcam) AND it's
    # leaving the host: stalkerware/teleware. Does not require a sensitive FILE.
    _capture = {"input_capture", "capture_api"}
    if _capture.intersection(signals) and _leaving.intersection(signals):
        signals.append("CORRELATION:captured_surveillance_exfil")
        score += CORRELATION_BONUS

    return {
        "schema": "anti-teleware/finding/v1",
        "pid": obs.get("pid"),
        "comm": comm,
        "exe": exe,
        "uid": obs.get("uid"),
        "ppid": obs.get("ppid"),
        "cmdline": obs.get("cmdline"),
        "destination": {
            "ip": dest_ip,
            "port": obs.get("rem_port"),
            "host": dest_host,
            "party": party,
        },
        "sensitive_access": unexpected,
        "sensitive_access_allowlisted": [h for h in hits if h not in unexpected],
        "teleware_artifacts": artifacts,
        "signals": signals,
        "beaconing": beaconing,
        "reverse_shell_fd": bool(obs.get("reverse_shell_fd")),
        "binary_inspection": bin_detail,
        "score": score,
        "severity": _severity(score),
    }


def is_actionable(finding: dict, min_severity: str = "low") -> bool:
    order = ["none", "low", "medium", "high", "critical"]
    return order.index(finding["severity"]) >= order.index(min_severity)
