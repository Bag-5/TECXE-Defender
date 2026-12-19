# Roadmap: Phases 31-80

Phases 01-30 delivered the foundation: backend, auth/RBAC, Windows and Linux agents, deterministic detection, investigations, optional AI analysis, constrained response execution, and release hardening. Phases 31-80 extend TECXE Defender toward a production-grade XDR platform.

Each phase lists its **goal** and **done when** criteria. Phases within a track build on each other; tracks can run partly in parallel. The existing safety rules from the development guide still apply: detection stays deterministic without AI, response actions stay constrained and audited, and nothing is deployed to a hosted database without confirmed backup/recovery.

**Resource budget.** The development machine has about 4 GB of RAM and 2 CPU cores, and no Docker. Each phase must add no new always-on server process: no Redis, ClickHouse, Prometheus, Elasticsearch or similar. Use the existing Postgres/Neon database, SQLite, and in-process workers. Heavy work (load tests, sandboxing) runs in CI or on optional hosted services.

## Implementation status (2026-12-18)

Phases 31-80 are implemented locally with backend, agent, and frontend tests, and migration `0006_phases_59_80` is applied to the Neon development database. Where the plan changed to fit the no-Docker, 4 GB budget or platform limits, the reason is below.

| Phase | Status | Notes |
|---|---|---|
| 31-36 | Done | CI, native deployment, staging runbook, `/metrics`, database job queue and scheduler, database rate limiter |
| 37 | Done | Agent self-hash and config-change checks, alerts for tampering and silence, single-use uninstall tokens. This gives tamper *evidence*: an admin on the host can still stop the service, and the silence alert covers that case |
| 38 | Done | Ed25519-signed manifests, rollout rings, size and hash checks, staged install with a rollback marker. The service wrapper that installs the staged wheel on restart is not written yet |
| 39 | Changed | Reads PowerShell 4104, Sysmon and DNS-client channels through `wevtutil` instead of a live ETW consumer (native code, high RAM) |
| 40 | Changed | Uses the kernel proc connector (event-driven, root only) instead of eBPF, because BCC and LLVM need hundreds of MB of RAM. Falls back to polling |
| 41 | Changed | macOS uses Apple's `eslogger` (Endpoint Security events as JSON) because a Python agent cannot hold the ES entitlement. Falls back to psutil |
| 42 | Done | Critical-file FIM with before/after hashes and a persisted baseline. It does not report which process made the change |
| 43 | Done | CPU and memory budgets, 2-level backpressure, status in the heartbeat |
| 44 | Done | Cached policy for offline use. Local blocking is off by default and limited to 4 high-confidence indicators |
| 45 | Done | Sigma compiler and evaluator (selections, modifiers, `1 of`/`all of`). Aggregation conditions are rejected |
| 46 | Done (optional) | YARA rules are sent in the agent policy and compiled when the optional `yara-python` extra is installed. New executables are scanned (30 MB cap, results cached). Without the package the agent reports `unavailable` |
| 47 | Done | Technique-to-tactic map and `/attack/coverage` matrix with hit counts |
| 48 | Done | Sequence rules per endpoint or across all endpoints by user; 2 built-in multi-stage rules |
| 49 | Done | Per-host baselines (processes, public destinations, login hours) after a 7-day learning period |
| 50 | Done | Versioned custom rules, unit tests per rule, shadow mode, two-person activation, built-in rule disable |
| 51 | Done | 6 attack scenarios replayed through the real engine in CI and at `/detection/simulate` |
| 52 | Done | Scoped suppressions with expiry and hit counts; per-rule false-positive rates |
| 53 | Done | Explainable endpoint and user risk scores |
| 54-55 | Done | TXT/CSV/STIX feeds, IOC matching during ingestion, retro-match of the last 7 days |
| 56 | Done | Offline IP scope, intel and sighting lookups; optional GeoIP and VirusTotal; DB cache |
| 57 | Partial | Inventory on all OSes; CVE matching via OSV covers Linux distribution packages only |
| 58 | Changed | Hash-only reputation lookup with approval. File upload needs forensic collection (Phase 63) |
| 59-64 | Done | Hunting query language (filters, time ranges, stats, sort, limit) with saved queries; cross-host attack timeline, entity graph, and process trees. Dashboard pages under `/hunting` and `/investigation` |
| 65-70 | Done | Response automation with dry-run and approval gates; read-only live console allowlist; forensics collection with approval and chain of custody; retention/archival with hashes; SOAR playbooks with versioning; notifications, ticketing, SIEM export, and scoped API keys. Dashboard pages under `/console`, `/forensics`, `/playbooks`, `/integrations` |
| 71-74 | Done | AI triage, natural-language hunting, incident report drafting, guardrails self-test, and offline eval. All AI output is advisory and never authoritative. Dashboard page under `/ai` |
| 75-80 | Done | Multi-tenant RLS policies, host groups, versioned policy profiles and assignments, compliance reports (CIS, ISO 27001, SOC 2, PCI DSS), SOC/executive dashboards with PDF snapshots, MFA, SSO providers, SCIM, and a tamper-evident audit hash chain. Dashboard page under `/enterprise` and a Security tab in `/settings` |
| 81 | Done | Tauri 2 desktop shell: window, tray (open/quit), single instance, remembered window state. Verified on this machine |
| 82 | Done | NSSM services for API, Web and Agent (agent starts after enrollment); logs in `%ProgramData%\TECXE-Defender\logs`. API and Web verified running |
| 83 | Done (v1) | Inno Setup installer for the desktop console with icon, wizard images, desktop/startup shortcut options. Silent install verified; service installation stays a separate admin step |
| 84 | Planned | First-run wizard (database check, first admin, service readiness) |
| 85 | Planned | Signed update manifest and rollout rings |
| 86 | Partial | Installer compiled locally; CI publishing of artifacts still to do |
| 87-89 | Done | Theme system (System/Light/Dark, persisted), role accent colours (admin gold, analyst blue, viewer slate), Appearance settings tab |
| 90 | Partial | Contrast fixes applied for nav, badges and banners in light mode; full WCAG audit pending |
| 91-100 | Planned | Onboarding, glossary, demo data, packaged agent enrollment, performance, backup, install matrix, security review, go-live docs |

Dashboard pages exist for every major feature area: endpoints, events, alerts, incidents, hunting, investigation, response, console, forensics, playbooks, integrations, AI operations, enterprise administration, and settings.

---

## Track A: Production readiness (31-36)

**31. Commit, CI pipeline, and quality gates**
Goal: land the Phase 16-30 work in reviewed commits and run every gate on each push.
Done when: GitHub Actions runs backend/agent pytest, frontend typecheck/build, ruff/mypy, Alembic offline SQL, and secret scanning on every PR.

**32. Native deployment (no Docker)**
Goal: reproducible installs without containers.
Done when: scripts set up the backend and frontend from virtual environments and npm, run them as OS services (systemd units and a Windows service), and use a health-check script; one command starts the local stack.

**33. Staging environment on Neon**
Goal: a hosted test environment separate from production.
Done when: staging DB branch, migration-apply runbook with backup/restore check, and a smoke-test script pass against staging.

**34. Observability: logs, metrics, traces**
Goal: see what the platform itself is doing.
Done when: structured JSON logs with request IDs, Prometheus metrics (ingest rate, queue depth, detection latency, action outcomes), and OpenTelemetry traces across API and workers.

**35. Background workers and queue**
Goal: move detection, enrichment, and AI calls off the request path.
Done when: Redis-backed task queue (e.g. arq/Celery/Dramatiq) with retries, dead-letter queue, and worker metrics; ingestion endpoints return quickly under load.

**36. Distributed rate limiting and load testing**
Goal: prove the system holds up with many endpoints.
Done when: Redis-backed rate limits replace in-process ones, and a Locust/k6 test simulating 1,000 agents records throughput and p95 latency baselines.

## Track B: Agent power and resilience (37-44)

**37. Agent self-protection and tamper detection**
Goal: make the agent hard to silently disable.
Done when: service watchdog, config/binary integrity checks, heartbeat gaps raise backend alerts, and an uninstall requires a server-issued token.

**38. Signed agent auto-update**
Goal: roll out agent versions safely.
Done when: agents fetch signed update manifests, verify signatures before install, support staged rollout rings, and roll back on failed health checks.

**39. Windows ETW and Sysmon-grade telemetry**
Goal: richer Windows visibility.
Done when: ETW providers for process, image load, registry, DNS, and PowerShell script block logging feed the normalized event contract.

**40. Linux eBPF collector**
Goal: low-overhead, kernel-level Linux telemetry.
Done when: eBPF-based exec, connect, and file-open tracing replaces polling where the kernel supports it, with a fallback to the Phase 28 collectors.

**41. macOS agent adapter**
Goal: cover the third major desktop OS.
Done when: a macOS platform package using Endpoint Security framework events emits the shared contract, with its own tests and packaging.

**42. File integrity monitoring (FIM)**
Goal: detect changes to critical files and configs.
Done when: policy-defined paths are baselined and hashed, and changes produce events with before/after hashes and the responsible process.

**43. Agent resource governance**
Goal: never let the agent hurt the endpoint.
Done when: CPU/memory/disk budgets are enforced with backpressure, outbox size caps, and per-collector throttling, with metrics reported in heartbeats.

**44. Offline mode and local enforcement**
Goal: protect endpoints with no network connection.
Done when: cached policies and local detection rules keep running offline, high-confidence local blocks are allowed by policy, and everything syncs on reconnect.

## Track C: Detection engineering (45-53)

**45. Sigma rule support**
Goal: use the community detection ecosystem.
Done when: Sigma YAML rules compile to the internal rule engine, with field mappings for the normalized schema and a test corpus.

**46. YARA scanning**
Goal: content-based malware detection.
Done when: agents scan new and modified executables with a signed, server-distributed YARA ruleset, and matches become alerts with rule metadata.

**47. MITRE ATT&CK mapping and coverage view**
Goal: show what the system can and cannot detect.
Done when: every rule carries technique IDs, and the dashboard shows an ATT&CK matrix heatmap of rule coverage and recent hits.

**48. Correlation engine and multi-stage detection**
Goal: catch attacks spread across events and hosts.
Done when: time-windowed sequence and threshold rules (e.g. failed logons followed by success then new service) correlate across endpoints and auto-group into incidents.

**49. Behavioral baselining and anomaly detection**
Goal: flag the unusual, not just the known-bad.
Done when: per-host and per-user baselines (process rarity, login times, network destinations) score anomalies deterministically, with tunable thresholds and explanations.

**50. Rule lifecycle management**
Goal: treat detections as code.
Done when: rules are versioned, have test cases, can run in silent/shadow mode, and promote to active through an approval step with change history.

**51. Detection testing with attack simulation**
Goal: prove the rules fire.
Done when: an Atomic Red Team-style harness replays synthetic attack telemetry in CI and reports which rules fired or missed.

**52. Alert tuning and suppression**
Goal: cut alert fatigue.
Done when: analysts can create scoped suppressions/exclusions with expiry and reason, and the dashboard reports false-positive rates per rule.

**53. Risk scoring for hosts and users**
Goal: prioritize what matters.
Done when: alerts, vulnerabilities, and anomalies roll up into explainable risk scores per endpoint and identity, shown in a ranked dashboard view.

## Track D: Threat intelligence and enrichment (54-58)

**54. Threat intel feed ingestion**
Goal: match telemetry against known-bad indicators.
Done when: STIX/TAXII and CSV feeds (e.g. abuse.ch, OTX) import IOCs with source, confidence, and expiry, refreshed on a schedule.

**55. IOC matching pipeline**
Goal: automatic indicator hits.
Done when: hashes, IPs, domains, and URLs in events are matched against active IOCs, including retroactive matching against recent history when new IOCs arrive.

**56. Enrichment services**
Goal: give analysts context without leaving the dashboard.
Done when: GeoIP, ASN, WHOIS, file reputation, and code-signing status are cached and shown on alerts, with provider calls optional and rate-limited.

**57. Vulnerability and software inventory**
Goal: know what is exposed.
Done when: agents report installed software and versions, the backend matches them to CVEs (NVD/OSV), and the dashboard lists vulnerable hosts by severity.

**58. Malware sandbox integration**
Goal: deeper verdicts on suspicious files.
Done when: an optional, admin-approved connector submits samples to a sandbox and attaches the verdict to the alert, with file upload gated by policy.

## Track E: Investigation and hunting (59-64)

**59. Threat hunting query language**
Goal: let analysts search all telemetry.
Done when: a safe, parameterized query language (no raw SQL) supports filters, aggregations, and time ranges across events, with saved queries.

**60. Process tree and attack timeline visualization**
Goal: see an attack's story at a glance.
Done when: the dashboard renders interactive process trees and cross-host timelines for any alert or incident.

**61. Entity graph investigation**
Goal: pivot between related things.
Done when: a graph view links hosts, users, processes, files, IPs, and domains, and clicking any node shows related alerts and events.

**62. Live response console**
Goal: investigate a live endpoint safely.
Done when: an audited, RBAC-gated console runs a fixed allowlist of read-only commands (process list, connections, file hash, autoruns) with session recording.

**63. Forensic artifact collection**
Goal: collect evidence on demand.
Done when: approved collection jobs gather defined artifacts (prefetch, event logs, shell history, memory dump where allowed) with chain-of-custody hashes.

**64. Scalable telemetry storage and retention**
Goal: keep months of data affordably.
Done when: hot data stays in Postgres (partitioned by time), older data moves to ClickHouse or object storage in Parquet, and retention policies are configurable per tenant.

## Track F: Response and automation (65-70)

**65. Network isolation (host containment)**
Goal: cut off a compromised host while keeping management access.
Done when: an approved action applies firewall rules on Windows/Linux allowing only backend traffic, verifies it, and reverses cleanly.

**66. Expanded response actions**
Goal: more ways to contain threats.
Done when: disable user, kill process tree, delete persistence entry, block hash, and restore from quarantine are added under the Phase 26 constraints (allowlisted, verified, journaled).

**67. SOAR playbooks**
Goal: automate repeatable response.
Done when: playbooks defined as versioned YAML chain enrichment, notification, and response steps, with human approval gates for destructive steps and a dry-run mode.

**68. Notifications and integrations**
Goal: reach analysts where they work.
Done when: alerts route to email, Slack/Teams, PagerDuty, and webhooks based on severity and on-call rules, with delivery retries.

**69. Ticketing integration**
Goal: fit into existing workflows.
Done when: incidents sync two-way with Jira/ServiceNow, keeping status and comments in step.

**70. SIEM export and API**
Goal: work with the customer's existing stack.
Done when: alerts and events stream to Splunk, Elastic, and Sentinel via syslog/CEF/HTTP, and a documented public REST API has scoped API keys.

## Track G: AI-assisted operations (71-74)

**71. AI triage assistant**
Goal: faster first look at each alert.
Done when: optional AI summaries rank alert likelihood and suggest next steps, always labeled advisory, with the evidence used shown and no autonomous action.

**72. Natural-language hunting**
Goal: let analysts ask questions in plain language.
Done when: AI translates questions into the Phase 59 query language, shows the generated query for review, and runs it only on analyst confirmation.

**73. AI incident reports**
Goal: cut reporting time.
Done when: one click drafts an incident report (timeline, impact, actions, recommendations) for analyst editing and export to PDF.

**74. AI evaluation and guardrails**
Goal: trust the AI features.
Done when: an offline eval set measures summary accuracy and hallucination rates, and PII redaction plus prompt-injection defenses are tested.

## Track H: Enterprise and platform (75-80)

**75. Multi-tenancy**
Goal: serve multiple organizations from one deployment.
Done when: tenant isolation is enforced at the query layer (with Postgres row-level security), tested by cross-tenant access tests.

**76. SSO and MFA**
Goal: enterprise identity.
Done when: OIDC/SAML SSO (Entra ID, Okta, Google), TOTP/WebAuthn MFA, and SCIM user provisioning work alongside existing RBAC.

**77. Policy management**
Goal: central control of agent behavior.
Done when: policies (collectors, rules, response permissions, exclusions) are assigned by host group and tag, versioned, and pushed to agents.

**78. Compliance reporting**
Goal: support audits.
Done when: scheduled reports map controls to CIS, ISO 27001, SOC 2, and PCI DSS evidence, and the audit log is tamper-evident (hash-chained).

**79. Executive and SOC dashboards**
Goal: the right view for each audience.
Done when: SOC metrics (MTTD, MTTR, alert volume, analyst workload) and executive posture summaries are available with scheduled PDF delivery.

**80. Security audit and v1.0 release**
Goal: ship with confidence.
Done when: an external penetration test and threat model review are completed and fixed, SBOMs and signed releases are published, and the 1.0 install and upgrade docs are verified end to end.

---

## Track N: Installable desktop product (81-86)

Goal: TECXE-Defender as a Windows app someone double-clicks, not two dev servers.

**81. Tauri desktop shell**
Goal: a real window around the dashboard.
Done when: a Tauri 2 app opens the local dashboard, has a tray icon (open/quit), runs a single instance that focuses the existing window, and remembers window size and position.

**82. Windows services packaging**
Goal: the stack survives reboots without a terminal.
Done when: WinSW services run the API, the web dashboard and the agent; configuration and logs live under `%ProgramData%\TECXE-Defender`; start/stop/restart verified.

**83. Inno Setup installer**
Goal: one setup exe.
Done when: the installer ships the desktop app plus services, offers desktop and start-at-login shortcuts, upgrades in place, and its uninstaller stops services but keeps configuration and data.

**84. First-run experience**
Goal: zero-terminal onboarding.
Done when: first launch checks the database connection, creates the first administrator, and shows service readiness before the dashboard opens.

**85. App updates**
Goal: keep installs current without re-downloading by hand.
Done when: a signed update manifest is checked on demand and updates roll out in rings.

**86. Release pipeline**
Goal: every release reproducible.
Done when: CI produces the installer, checksums and a changelog, and publishes versioned artifacts.

## Track O: Themes and role identity (87-90)

Goal: the interface looks different for each role and works in every light condition.

**87. Theme system**
Goal: System / Light / Dark.
Done when: all surfaces come from CSS tokens, the choice persists per browser, and "System" follows the OS setting live.

**88. Role-based colours**
Goal: you know who is signed in at a glance.
Done when: administrator (gold), analyst (blue) and viewer (slate) accents apply to navigation, badges and buttons, independently of the light/dark theme.

**89. Appearance settings**
Goal: user control without developer help.
Done when: an Appearance tab offers the three themes plus a role-colour explanation, applied instantly.

**90. Accessibility audit**
Goal: readable for everyone.
Done when: every theme x role combination meets WCAG AA contrast for text and controls, and keyboard focus is visible.

## Track P: Language and onboarding (91-93)

**91. Plain-English pass**
Goal: a non-expert understands every screen.
Done when: every page title, empty state and error message is rewritten in everyday language.

**92. Guided onboarding**
Goal: first-login confidence.
Done when: a checklist walks a new user through overview, one alert, and one investigation, and remembers progress.

**93. Glossary and tooltips**
Goal: security terms explained where they appear.
Done when: inline explanations cover the common terms (endpoint, telemetry, alert, incident, indicator, IOC, quarantine, isolation).

## Track Q: Operational depth (94-97)

**94. Demo data pipeline**
Goal: a believable demo and reproducible screenshots.
Done when: one command seeds realistic endpoints, events and alerts, and a script regenerates the README images.

**95. Packaged agent enrollment**
Goal: the installed agent joins without a terminal.
Done when: the desktop app can approve a local agent enrollment through the admin UI.

**96. Performance pass**
Goal: snappy on a 4 GB machine with a hosted database.
Done when: hot queries have indexes, repeated requests are cached or batched, and login latency is measured and reduced without weakening hashing in production.

**97. Backup and restore**
Goal: never lose configuration or evidence.
Done when: a script backs up configuration and data, and a restore is verified from the backup.

## Track R: Release readiness (98-100)

**98. Install test matrix**
Goal: prove the installer, not just the dev tree.
Done when: fresh install, upgrade, repair, and uninstall-preserves-data are each verified on a clean Windows user profile.

**99. Security review**
Goal: the packaged app is as hardened as the code.
Done when: code signing plan, CSP, least-privilege service accounts, and "no secrets in the installer" are reviewed and recorded.

**100. Documentation and go-live**
Goal: hand over a finished product.
Done when: INSTALL, UPGRADE, the operator handbook and the README are current, and the release checklist is signed.

---

## Suggested order

1. **31-36 first.** Without CI, native deployment, workers, and observability, everything after is risky to build.
2. Then **37-38** (agent self-protection and updates) and **45-48** (detection depth), the biggest gains in protection.
3. Then **54-55**, **59-60**, and **65-67**: intel, hunting, and response.
4. AI (71-74) and enterprise features (75-80) come last because they build on everything else.
