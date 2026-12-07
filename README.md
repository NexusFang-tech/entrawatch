# ENTRA::WATCH

Cloud threat detection for Microsoft Entra ID / M365. Ingests Entra **sign-in**
and **audit** logs, runs a catalog of behavioral detections, and emits findings
mapped to **MITRE ATT&CK** — the dynamic counterpart to COUNTY-GRID's static
posture auditing.

> Part of the NexusFang-tech security suite — SIGNAL::WATCH (detection engine),
> COUNTY-GRID (posture auditor), ENTRA::WATCH (cloud threat detection).

![ENTRA::WATCH dashboard — summary tiles, MITRE ATT&CK coverage heatmap, and findings](docs/dashboard.png)

## Why

COUNTY-GRID answers *"is my tenant configured securely?"* ENTRA::WATCH answers
*"is my tenant being attacked right now?"* — account takeover, MFA-bypass, and
illicit-consent patterns that static config review can't see, detected against
real sign-in telemetry.

## Architecture

```
Entra logs ──▶ ingest ──▶ detection catalog ──▶ findings ──▶ report / dashboard
(sign-in,      (file or     (behavioral,          (severity,     (CLI now,
 audit)         Graph API)   ATT&CK-mapped)        evidence,       web next)
                                                   ATT&CK)
```

Two input modes:

- **File mode (v0.1, now):** read logs exported from **Entra admin center →
  Monitoring & health → Sign-in logs → Download → JSON**, or pulled via Graph.
- **Live mode (next):** pull directly from Microsoft Graph
  (`auditLogs/signIns`, `auditLogs/directoryAudits`) using an app registration
  with `AuditLog.Read.All` (+ `IdentityRiskEvent.Read.All` for risk), reusing
  COUNTY-GRID's client-credentials pattern.

## Detection catalog

| # | Detection | Signal | ATT&CK | Status |
|---|-----------|--------|--------|--------|
| 1 | **Impossible travel** | two successful sign-ins too far apart for the time between them | T1078 | ✅ v0.1 |
| 2 | **Legacy-auth success** | successful sign-in over IMAP/POP/SMTP/MAPI/EAS (MFA-bypass path) | T1078.004 | ✅ v0.1 |
| 3 | **MFA-fatigue bombing** | burst of denied MFA prompts to one user (errorCode 500121), esp. ending in a grant | T1621 | ✅ v0.2 |
| 4 | **Password spray** | one source IP, many distinct users, mostly failures (errorCode 50126/50053) | T1110.003 | ✅ v0.2 |
| 5 | **Risky OAuth consent** | new consent to high-privilege scopes (directory audit log) | T1528 | ▫ next |
| 6 | **Entra-surfaced risk** | ride Microsoft's ML: anonymizer IP / unfamiliar features | T1078 | ▫ next |

Each finding carries its ATT&CK technique, so coverage rolls up into an
ATT&CK heatmap in the dashboard phase.

## Tuning (`config.json`)

Detections read an optional allowlist so known infrastructure doesn't generate
noise. Copy `config.example.json` → `config.json` (gitignored) and fill in your
tenant:

```json
{
  "trustedApps":     ["Contoso Web Portal", "Partner SSO Connector"],
  "trustedAccounts": ["svc-scanner@contoso.com"],
  "trustedIPs":      ["203.0.113.10"],
  "trustedASNs":     [],
  "impossibleTravelInteractiveOnly": false
}
```

- **trustedApps / trustedIPs / trustedASNs** — origins that are *your*
  infrastructure (a web app, a connector, a VPN/datacenter egress). They never
  anchor an **impossible-travel** pair and are skipped as a **password-spray**
  source, because a server's IP isn't a human's location and a shared gateway
  isn't an attacker.
- **trustedAccounts** — known service mailboxes. **Legacy-auth** findings about
  them are *annotated*, never hidden — a compromised service account is still an
  incident.

Pass a different path with `-config`. Missing file = no tuning (safe default).

## Usage

```bash
go build -o entrawatch ./cmd/entrawatch

# human-readable report
./entrawatch -f signins.json

# findings as JSON (pipe to a dashboard or SIEM)
./entrawatch -f signins.json -json

# generate the HTML dashboard — summary tiles, ATT&CK coverage heatmap, findings
./entrawatch -f signins.json -html report.html
```

Try it on the bundled synthetic batch:

```bash
go run ./cmd/entrawatch -f testdata/signins_sample.json
```

### Live mode (Microsoft Graph)

Pull sign-ins straight from the tenant instead of exporting JSON. Needs an app
registration with the **AuditLog.Read.All** application permission (admin
consented); the tenant needs Entra ID P1/P2 for the sign-in logs API.

Supply credentials via environment variables — never committed:

```powershell
$env:ENTRAWATCH_TENANT_ID     = "<tenant-guid>"
$env:ENTRAWATCH_CLIENT_ID     = "<app-client-id>"
$env:ENTRAWATCH_CLIENT_SECRET = "<client-secret>"

go run ./cmd/entrawatch -live -days 7 -html report.html
```

It performs the client-credentials grant, pages `auditLogs/signIns` via
`@odata.nextLink`, and feeds the same detectors as file mode.

## Layout

```
cmd/entrawatch/      CLI entrypoint
internal/model/      Graph signIn schema + tolerant JSON parser
internal/detect/     detection framework + one file per detection
testdata/            synthetic sign-ins that trip the detections
```

Adding a detection is one self-contained file in `internal/detect/` that
implements `Detector` and calls `Register()` in its `init()`.

## Tests

```bash
go test ./...
```

Each detector has table-driven tests covering the fire path, the severity
escalation (spray landed, user caved), and the negatives that must stay quiet
(shared-NAT gateway, trusted-origin suppression, below-threshold bursts) — so a
future change can't silently regress a detection.

## Roadmap

- [x] v0.1 — framework, file ingest, impossible-travel + legacy-auth
- [x] v0.2 — config allowlist tuning, MFA-fatigue, password-spray
- [x] v0.3 — HTML dashboard report with MITRE ATT&CK coverage heatmap
- [x] v0.4 — live Microsoft Graph ingestion (app-only auth) + test suite
- [ ] v0.5 — directory-audit ingest: risky OAuth consent (T1528), Entra risk passthrough
- [ ] v0.6 — geo map + timeline views; scheduled service mode (NSSM) with alert routing
