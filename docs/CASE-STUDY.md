# ENTRA::WATCH — Cloud Threat Detection for Microsoft Entra ID

**A Go tool that ingests Microsoft Entra sign-in logs — from a file or live via Microsoft Graph — runs a catalog of behavioral detections mapped to MITRE ATT&CK, and renders the findings as a dashboard. Built, tested, and tuned against a live 80-user M365 tenant.**

Repo: `github.com/NexusFang-tech/entrawatch` · Language: Go · Part of the NexusFang-tech security suite (SIGNAL::WATCH, COUNTY-GRID, ENTRA::WATCH).

---

## The problem

COUNTY-GRID (my M365 posture auditor) answers *"is my tenant configured securely?"* It can't answer *"is my tenant being attacked right now?"* — account takeover, MFA-bypass, and credential attacks that only show up in behavior, not configuration. ENTRA::WATCH is the dynamic counterpart: it reads sign-in telemetry and flags the patterns that matter.

## What it does

Four behavioral detections, each mapped to a MITRE ATT&CK technique:

| Detection | Signal | ATT&CK |
|-----------|--------|--------|
| Impossible travel | two sign-ins too far apart for the time between them | T1078 |
| Legacy-auth success | successful sign-in over IMAP/POP/SMTP (MFA-bypass path) | T1078.004 |
| Password spray | one source IP, many users, mostly failures | T1110.003 |
| MFA fatigue | a burst of denied push challenges, especially one ending in a grant | T1621 |

Findings carry severity, evidence, and the ATT&CK technique, so coverage rolls up into a heatmap in the dashboard.

## Architecture

- **Pluggable detector registry.** Each detection is one self-contained Go file that implements a `Detector` interface and registers itself in its `init()`. Adding a detection is adding a file — no wiring.
- **Two ingest modes.** A tolerant JSON parser reads exported logs; a Graph client pulls live via the client-credentials (app-only) flow, paging `auditLogs/signIns` through `@odata.nextLink`.
- **Three outputs.** Human-readable console, JSON (for a SIEM), and a self-contained HTML dashboard with summary tiles and a MITRE ATT&CK coverage heatmap.
- **Config-driven tuning.** An optional allowlist (trusted apps, accounts, IPs, ASNs) tells detections which origins are infrastructure vs. humans — so tuning out noise is a config change, not a code change. Secrets and real tenant data stay out of the repo by design.

## Proven against a live tenant

The part that makes this real: I ran it against **1,597 sign-ins over 7 days** from a production M365 tenant.

The first live run threw **23 findings, 13 of them "impossible travel" High alerts.** Rather than trust them, I triaged — and every one shared a tell: one leg was always the same IP (`66.194.217.2`, geolocating to San Jose), paired with each user's real location, under Microsoft first-party apps (Office Online SSO, Authentication Broker, Teams). That IP wasn't a person teleporting — it was Microsoft's own SSO/token backend egress, shared across many users.

**One allowlist entry** dropped those 13 alerts to 1, no code change. The last remaining High was a *different* false positive — one IP that a geo-database resolved to two different cities, reading as infinite-speed travel — which I fixed with a same-IP guard in the detector (and a test).

What survived the tuning was the real signal: **two service accounts using Authenticated SMTP daily — a live MFA-bypass path** in the tenant, which I then remediated.

That arc — 23 noisy alerts → a clean, true signal, by distinguishing infrastructure from humans — is the core discipline of detection engineering.

## Engineering practices

- **20-test suite** covering every detector's fire path, severity escalation (spray landed, user caved), and the negatives that must stay quiet (shared-NAT gateway, trusted-origin suppression, below-threshold bursts).
- **No secrets in the repo.** Graph credentials via environment variables; real tenant allowlist gitignored; only synthetic sample data committed.
- **Tuning without redeploys.** The allowlist is the operator's surface; the code is stable.

## Skills demonstrated

Go · Microsoft Graph API (app-only auth, paging) · Microsoft Entra ID / M365 security · MITRE ATT&CK mapping · detection engineering & false-positive tuning · test-driven development · security-conscious design (secrets hygiene, least privilege).

## Roadmap

Risky OAuth consent detection (T1528) from the directory audit log · Entra Identity Protection risk passthrough · geo-map and timeline views · scheduled service mode with alert routing.
