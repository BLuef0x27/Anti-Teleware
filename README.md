# Anti-Teleware

**Detect covert telemetry collection and silent exfiltration — by any agent or
process on the host.**

> *teleware* (n.): spyware that quietly gathers a person's telemetry and ships it
> to a third party without their knowledge.
> **anti-teleware** finds the thing. It is not the thing.

Anti-Teleware is a host-based, **read-only** detector for Linux. It watches for
the one pattern that defines teleware:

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

# tune out your own infra + expected credential readers
cp config/allowlist.example.json config/allowlist.json   # edit it
python -m antiteleware scan -a config/allowlist.json
```

Run with `sudo` to see processes you don't own (socket→PID mapping needs
`CAP_SYS_PTRACE`); unprivileged, you still see your own.

Exit codes: `0` clean, `2` findings, `1` error — CI/cron friendly.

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
  classify.py    pure: destination buckets, sensitive-path + known-reader logic
  detect.py      pure: signal scoring + the exfil correlation
  proc_linux.py  read-only /proc collection (testable parsers)
  monitor.py     one-shot + continuous engine, beacon tracker
  __main__.py    CLI
tests/           unittest (no network, no live /proc needed)
config/          allowlist example
docs/            detection model + limits
```

## Tests

```bash
python -m unittest discover -s tests -v
```

CI runs the suite on 3.10 and 3.12 plus a read-only scan smoke test.
