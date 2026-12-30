# Detection model

Anti-Teleware detects one thing well: **a process covertly reading a person's
sensitive data and silently shipping bytes to a third party.** It is host-based,
read-only, and Linux-only (reads `/proc`). It never blocks, kills, or modifies
anything — it observes and scores.

## The core correlation

Either half of the pattern is usually benign:

| Half | On its own |
|------|------------|
| Reads `~/.ssh`, cloud creds, browser logins, keyrings, `.env` … | a backup tool, the browser, `ssh` |
| Opens a connection to a public (non-allowlisted) host | every web client on the box |

Together — an **unexpected** reader of sensitive data that is **also** egressing
to a **third party** — is the teleware signature. That co-occurrence earns the
`CORRELATION:exfil_of_sensitive_data` signal and a large score bonus.

## Signals and weights

| Signal | Weight | Meaning |
|--------|-------:|---------|
| `third_party_egress` | 3 | peer IP is public and not on your allowlist |
| `sensitive_access` | 3 | reads a sensitive category it has no business reading |
| `many_sensitive_categories` | 1 | ≥2 distinct sensitive categories at once |
| `covert_background` | 2 | no controlling TTY **and** egressing outside (a daemon, not you) |
| `deleted_binary` | 3 | `/proc/pid/exe` is `(deleted)` — fileless / self-deleting |
| `runs_from_tmp_or_hidden` | 2 | binary lives in `/tmp`, `/dev/shm`, a hidden dir … |
| `beaconing` | 3 | callbacks to the same peer at a steady interval (telemetry cadence) |
| `ai_inference_dest` | 1 | peer resolves to a known model/inference endpoint (context) |
| `tunnel_tool` | 3 | ngrok / chisel / socat / cloudflared / frp / gost … |
| `ssh_port_forward` | 3 | `ssh -L/-R/-D/-w` (a tunnel, not an interactive login) |
| `dns_tunnel_tool` | 3 | iodine / dnscat2 / dns2tcp … |
| `reverse_shell_fds` | 4 | stdin/stdout/stderr **are** the outbound socket |
| `binary_embedded_ioc` | 3 | attacker token baked into the binary (`LD_PRELOAD`, `/dev/tcp/`, `/.ssh/id_`, `meterpreter` …) |
| `binary_calls_home` | 3 | the binary embeds the exact host/IP it is connected to |
| `script_exfil_api` | 3 | interpreted agent calls `requests.post` / `smtplib` / `b64encode(os.environ` / `pynput` … |
| `packed_binary` | 2 | UPX magic or near-random entropy = hidden code |
| `crypto_staging` | 3 | a crypto CLI encrypting data: `openssl enc`, `gpg -c`, `age`, `7z -p`, `zip -e`, `rclone crypt` |
| `encrypts_before_exfil` | 3 | payload-crypto API in script source: `AES.new`, `ChaCha20`, `Fernet(`, `nacl.secret`, `PKCS1_OAEP` … |
| **CORRELATION:exfil_of_sensitive_data** | **+4** | sensitive_access **and** third_party_egress together |
| **CORRELATION:tunneled_exfil** | **+4** | a covert channel (tunnel/reverse-shell) **and** sensitive_access |
| **CORRELATION:encrypted_exfil** | **+4** | payload crypto **and** sensitive_access **and** it's leaving the host |

Severity bands: `critical ≥9`, `high ≥6`, `medium ≥4`, `low ≥2`.

## Looking inside the agent

Two deeper lenses run on top of the behavioural signals:

**Tunnels / covert channels** (`tunnels.py`, cheap — always on). Exfil hides in a
tunnel more often than it goes out cleanly labelled. We name the tools (ngrok,
chisel, cloudflared, socat, frp, gost, iodine, dnscat2 …), spot `ssh` turned into
a forward/reverse/dynamic/tun tunnel, and catch the reverse-shell shape where a
process's own std streams are wired to an outbound socket (very low FP). A tunnel
spawned by a flagged agent surfaces as its own observation (own PID, own peer).

**Binary / code inspection** (`binary_inspect.py`, gated). Reads the process's
executable via `/proc/<pid>/exe` — so it still works when the on-disk file was
deleted — and, for interpreted agents (python/node/ruby/…), reads the *script
source* named on the command line. It extracts strings and flags: attacker tokens
baked in, the exfil host it is *actively calling home to*, script-level exfil/
collection APIs (`requests.post`, `smtplib`, `pynput`, `ImageGrab`, `mss`…), and
packing/high entropy. Host strings alone are **not** scored — big legit binaries
embed thousands — they only matter via `binary_calls_home`. By default inspection
runs only on already-suspicious processes (score ≥3); `--inspect-binaries` forces
it on everything.

**Payload encryption** (`crypto.py` + `binary_inspect.py`). Covert exfil and
ransomware staging usually *encrypt or pack the data first*, so DLP and a human
reading the wire see only ciphertext. We detect **payload-level** crypto — a
crypto CLI used in its encrypting mode (`openssl enc`, `gpg -c`, `age`, `7z -p`,
`zip -e`, `rclone crypt`) or a payload-crypto API in script source — **not**
transport TLS, which every browser and `curl` uses and is not itself suspicious.
A crypto library merely being *mapped* into a process (`libgcrypt`, `libsodium`)
is **context only, never scored**: far too many benign GUI apps load one
(confirmed live against LibreWolf). The `encrypted_exfil` correlation fires only
when real payload crypto meets sensitive_access **and** the data is leaving —
which keeps legitimate encrypted backups (no sensitive-cred read, no covert
channel) from tripping it.

## Tuning against false positives (what we learned live)

The first live run flagged **LibreWolf** as critical — a browser reading its own
cookies/login DB while talking to the web is byte-for-byte the spyware pattern.
That is the hardest, most important FP for this detection, so it is handled
head-on:

- **Known readers.** Browsers/mail clients reading *their own* profile are
  allowlisted for `browser_creds`/`browser_cookies` (but still flagged if they
  read SSH keys or cloud creds). `ssh`, `gpg`, `aws`, `pass`, etc. are
  allowlisted for the categories they legitimately touch.
- **XDG dirs are not "hidden".** `.local`, `.cache`, `.config` do not trip
  `runs_from_tmp_or_hidden`; `~/.hidden/x` and `/tmp/x` still do.
- **Headless-only-when-outbound.** A no-TTY daemon talking to the LAN is
  ordinary and scores nothing; only no-TTY + third-party egress counts.
- **Allowlist your own infra** in `config/allowlist.json` so internal telemetry
  you consented to is not "third party".

## Known limits (be honest in a review)

- **Visibility needs privilege.** Mapping sockets to PIDs for processes you don't
  own needs root/`CAP_SYS_PTRACE`. Unprivileged, you see only your own processes.
- **Content, not confirmation.** It sees *that* a process reads creds and *that*
  it egresses; it does not read the TLS payload, so it infers exfil from
  behaviour, not from decrypted bytes. Pair with egress proxy/DLP for proof.
- **Open-FD snapshot.** It catches files held open at sample time; a process that
  reads-then-closes between samples can be missed. Shorten the interval, or pair
  with auditd/eBPF `open` events for completeness.
- **"Covert" is approximated.** True covertness = no disclosure to the user, which
  a host tool can't fully know; it is proxied by background + sensitive-read +
  third-party egress. Review flagged processes before acting.

## Roadmap ideas

- eBPF/auditd feed for open-then-close reads and exec provenance.
- Upload-volume accounting (bytes out per peer) via `/proc/pid/net` deltas.
- SNI/JA4 from a passive tap to confirm destination without reverse DNS.
- Emit findings as the project's receipts schema for a SOC pipeline.
