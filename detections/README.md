# Detections

Portable rules for teleware-class behaviour, to run in a SIEM/IDS alongside the
host scanner. Anti-Teleware already catches this behaviourally; these let you
alert on it in infrastructure you already run.

## Confidence — read this first

**Host/endpoint detection is the reliable control. Network detection is weak**
for this threat class, and these rules say so where it matters:

- The reported teleware modules **fetch a key and send an encrypted report over
  TLS to normal-looking vendor endpoints.** There is no reliable cleartext
  network IOC — a Suricata rule cannot tell an encrypted telemetry POST from any
  other HTTPS request without decryption. So the Suricata rules here are
  explicitly **hunting leads**, not high-fidelity alerts.
- The **file-name artifacts** (e.g. `umber-finch.bin`, `umber-finch*.json`) are
  high-confidence *but point-in-time and vendor-specific* — a module can be
  renamed or pulled (the Umber Finch test was reportedly closed). Treat a hit as
  "investigate", and keep the behavioural detection as the durable layer.

## Files

- `sigma/umber-finch-artifacts.yml` — file-creation of the named Umber-Finch
  artifacts. High confidence, point-in-time.
- `sigma/teleware-scan-then-report.yml` — behavioural: a desktop/Electron process
  that reads input/screen **and** beacons out. Medium confidence; tune per host.
- `suricata/umber-finch.rules` — **hunting only.** Flags the artifact names if
  they ever cross the wire in cleartext (they normally don't) + a JA4/beacon note.
- `auditd/anti-teleware.rules` — watch rules that power `scan --audit` (see repo root).

## The durable control

Prefer `antiteleware` itself for this threat: the `capture_api` / `input_capture`
signals (collection) + `encrypts_before_exfil` + `third_party_egress` correlate
to `captured_surveillance_exfil` / `encrypted_exfil` — catching a scan-then-
encrypted-report module **by behaviour**, whatever it's named. The
`known_teleware_artifact` signal adds the named-IOC layer on top.
