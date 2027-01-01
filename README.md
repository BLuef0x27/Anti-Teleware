# Anti-Teleware

**Detect covert telemetry collection and silent exfiltration — by any agent or
process on the host.**

> *teleware* (n.): spyware that quietly gathers a person's telemetry and ships it
> to a third party without their knowledge.
> **anti-teleware** finds the thing. It is not the thing.

Anti-Teleware is a host-based, **read-only** detector for **Linux, Windows 10/11,
and macOS**. It watches for the one pattern that defines teleware:

> a process **covertly reading a person's sensitive data** *and*
> **silently sending it to a third party.**

It never blocks, kills, injects, or modifies anything. It reads `/proc`, scores
behaviour, and writes an append-only findings trail. Stdlib only — no
dependencies.

## Why it exists

AI agents, "helpful" background utilities, and outright stalkerware all share a
tell: they read things they shouldn't (SSH keys, browser logins, cloud creds,
keyrings, `.env`) and then phone a server you never chose. Either half alone is
noise. The **co-occurrence**, from a headless or hidden process, beaconing on a
schedule — that is the signal this tool raises.

It also looks **inside** the agent:

- **Tunnels & covert channels** — ngrok/chisel/socat/cloudflared/frp/gost, `ssh`
  port-forwards (`-L/-R/-D/-w`), DNS tunnels (iodine/dnscat2), and the classic
  reverse shell where a process's std streams *are* the outbound socket.
- **Binary & code inspection** — reads the process's executable via
  `/proc/<pid>/exe` (works even if the file was deleted) and, for interpreted
  agents, the script source: flags baked-in exfil endpoints it's calling home to,
  exfil/collection APIs (`requests.post`, `smtplib`, `pynput`, `mss`…), attacker
  tokens, and packing/obfuscation.
- **Encryption-before-exfil** — spots the data being scrambled before it leaves:
  crypto CLIs in encrypting mode (`openssl enc`, `gpg -c`, `age`, `7z -p`,
  `zip -e`, `rclone crypt`) and payload-crypto APIs in script source
  (`AES.new`, `Fernet`, `nacl`…). Transport TLS is *not* flagged; a merely-loaded
  crypto lib is context, not a verdict.
- **Local-surveillance collection** — the *other* half of teleware: keyloggers
  (a non-input-stack process reading `/dev/input/event*`), screen grab and
  clipboard/webcam capture APIs. A capture signal + egress ⇒ `captured_surveillance_exfil`.
- **Read-then-close access** (Linux, `--audit`) — folds recent sensitive file-opens
  from the audit log in, so a process that reads a cred and closes it *between*
  FD snapshots is still caught.
- **Egress anomaly** (`--baseline` / `--learn`) — learn each process's normal
  peers, then flag a never-before-seen third-party destination a data-reader reaches.
- **Known-teleware artifacts** — named IOCs of reported modules (seed: the
  *Umber Finch* Claude-Desktop telemetry module — `umber-finch.bin` / `umber-finch*.json`).
  Vendor-neutral: covert collection + encrypted report is teleware whoever ships it.

**SIEM output:** `--format ecs|cef|vantage` emits findings for Elastic/ArcSight
or directly as a [vantage-soc](https://github.com/BLuef0x27/vantage-soc) analyst
`Alert`, with MITRE ATT&CK techniques mapped per signal. Portable rule pack in
[`detections/`](detections/) (Sigma + Suricata + auditd), honest about confidence.

## Install

```bash
git clone https://github.com/BLuef0x27/Anti-Teleware
cd Anti-Teleware
# no dependencies; Python 3.10+
```

## Use

```bash
# one-shot sweep of the host (read-only)
python -m antiteleware scan

# only show serious hits, as JSONL
python -m antiteleware scan --min-severity high --json

# watch continuously; append findings to a trail; detect beaconing over time
python -m antiteleware monitor --interval 30 --out findings.jsonl

# read-then-close coverage (Linux, needs auditd + the watch rules), new-destination
# anomaly (learn first in a known-good window), and SIEM output
python -m antiteleware scan --audit
python -m antiteleware scan --baseline egress.json --learn   # learn, then drop --learn
python -m antiteleware scan --format ecs   # or cef | vantage

# force binary/script inspection on every process, not just suspicious ones
python -m antiteleware scan --inspect-binaries

# tune out your own infra + expected credential readers
cp config/allowlist.example.json config/allowlist.json   # edit it
python -m antiteleware scan -a config/allowlist.json
```

Run with `sudo` to see processes you don't own (socket→PID mapping needs
`CAP_SYS_PTRACE`); unprivileged, you still see your own.

Exit codes: `0` clean, `2` findings, `1` error — CI/cron friendly.

### Platforms

| | Linux | Windows 10/11 | macOS |
|---|---|---|---|
| collection | `/proc` (stdlib) | PowerShell `Get-NetTCPConnection` + CIM `Win32_Process` | `lsof` + `ps` |
| conn → process | socket inode via `/proc/<pid>/fd` | `OwningProcess` | `lsof -iTCP` |
| "headless" (`covert_background`) | no controlling TTY | session 0 (non-interactive service) | no controlling tty (`??`) |
| binary/script inspection | `/proc/<pid>/exe` (survives deleted) + script | executable by path + script | executable by path + script |
| crypto libs mapped | `/proc/<pid>/maps` | — (crypto staging still via CLI/APIs) | — |
| reverse-shell FDs | yes (std streams = socket) | — (cmdline/binary heuristics) | — (cmdline/binary heuristics) |
| open-file sensitive access | `/proc/<pid>/fd` | best-effort (needs Sysinternals `handle.exe`) | `lsof -p` (REG files) |

The entire detection layer is shared — same signals, scores and JSONL schema —
so a finding reads the same on every OS. Run an elevated shell to see other users'
processes (Administrator on Windows; `sudo` on macOS for full `lsof -p` coverage).
OS-specific sensitive targets are covered: **Windows** — DPAPI, Credential
Vault, SAM/SYSTEM, `ntds.dit`, Edge/IE, `netsh portproxy`/`plink`,
`certutil -encode`/`cipher /e`, PowerShell/.NET APIs; **macOS** — the login/System
Keychain and Safari `Cookies.binarycookies`, with the `security` subsystem and
Safari allowlisted for their own reads.

## What a finding looks like

```
[CRITICAL] score=19 pid=4242 'python3' -> 8.8.8.8:443 (third_party) [unknown-collector.io]
      signals: third_party_egress, sensitive_access, many_sensitive_categories,
               covert_background, deleted_binary, beaconing,
               CORRELATION:exfil_of_sensitive_data
      reading: ssh_keys, browser_creds, cloud_creds
      exe: /tmp/.x/agent (deleted)
```

Full JSONL fields and the schema are in [`docs/DETECTIONS.md`](docs/DETECTIONS.md),
along with the signal weights, the false-positive tuning (yes, your browser reads
its own cookies — that's handled), and the honest limitations.

## Scope & ethics

This is a **defensive** tool for systems **you own or are authorized to monitor**.
It respects consent: it detects covert surveillance, it does not perform it. Use
on others' systems without authorization is both out of scope and, in most places,
unlawful.

## Layout

```
antiteleware/
  classify.py        pure: destination buckets, sensitive-path + known-reader logic
  detect.py          pure: signal scoring + the exfil/tunnel/crypto correlations
  tunnels.py         pure: tunnel tools, ssh/plink forwards, netsh, reverse-shell
  crypto.py          pure: payload-encryption CLIs + crypto-lib detection
  teleware_sigs.py   pure: named-IOC signatures for reported teleware modules
  binary_inspect.py  cross-platform binary/script string + entropy + crypto + capture
  formats.py         pure: ECS / CEF / vantage-soc Alert + MITRE ATT&CK map
  baseline.py        egress baseline (new-destination anomaly)
  collect.py         platform dispatcher -> snapshot()
  proc_linux.py      read-only /proc collection (Linux, testable parsers)
  collect_windows.py read-only PowerShell collection (Windows, testable parser)
  collect_macos.py   read-only lsof + ps collection (macOS, testable parsers)
  audit_linux.py     auditd open-event feed (read-then-close coverage)
  monitor.py         one-shot + continuous engine, beacon tracker
  __main__.py        CLI
tests/           unittest (no network, no live /proc needed)
config/          allowlist example
detections/      portable Sigma + Suricata + auditd rules
docs/            detection model + limits
```

## Tests

```bash
python -m unittest discover -s tests -v
```

CI runs the suite on 3.10 and 3.12 plus a read-only scan smoke test.
