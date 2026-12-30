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
| **CORRELATION** | **+4** | sensitive_access **and** third_party_egress together |

Severity bands: `critical ≥9`, `high ≥6`, `medium ≥4`, `low ≥2`.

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
