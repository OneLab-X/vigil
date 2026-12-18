# Changelog

All notable changes to Vigil are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).
Release notes for each GitHub release are taken from the matching section of this file.

## [Unreleased]

### Added
- Okta connector (identity provider). Reads the Okta System Log (`GET /api/v1/logs`) with an OAuth API Services app
  (`client_credentials` + `private_key_jwt`, scope `okta.logs.read`, RSA or EC keys) or an API token. Org URLs are
  limited to Okta-operated domains; paging follows only same-org `after` cursors and honours Okta rate-limit headers.
  The connection test flags scopes beyond `okta.logs.read`, or API-token owners with admin roles other than Read-only /
  Report Administrator, as over-privileged. DPoP-bound service apps are reported with a clear message (not supported
  yet). Events map to the canonical model (sign-in success/failure, rejected Okta Verify pushes, admin role grants,
  API token creation, policy and log-stream changes, ThreatInsight findings). New seed rules `VGL-OKTA-001…006`
  (MFA push fatigue, push accepted after rejections, threat/breached credential, admin role granted, impersonation,
  all MFA factors reset) reach existing organizations automatically. Fixtures, tests and
  `scripts/verify-okta-live.mts` included.

## [0.2.0] - 2026-12-04

Campaign intelligence release: detect, correlate, reconstruct, investigate and respond to coordinated attack
campaigns. Defaults keep current behaviour (legacy correlation, behavioural rules disabled, inventory off). Database
migrations `0010`–`0015` run automatically on upgrade.

### Added
- Campaign intelligence, phase 1 — entity foundation. Every ingested event now yields typed entities (`ip`,
  `netblock`, `asn`, `principal`, `access_key`, `user_agent_fp`, `path_template`, `resource`, `account`) stored in the
  new `entities` / `event_entities` tables (migration `0010`, row-level security, retention-aware). URL paths are
  templated (`/api/users/{int}`), user agents fingerprinted and classed (an `ai_agent_declared` class only when the
  client names itself as an AI agent), and AWS access keys / GCP service-account keys are linked by hashed reference
  only. Entity prevalence (share of actors seen with an entity over 7 days) is recomputed every 6 hours so shared NAT,
  CDN and common user agents can be discounted by the upcoming campaign correlator.
- Campaign intelligence, phase 2 — behavioural detection. New rule kind `behavior` evaluates an actor's events in
  epoch-aligned windows (≤ 24 h) against deterministic features: tempo and timing regularity, path breadth,
  sequential-id enumeration, 404/403 ratios, adaptive retries after denial, cloud API breadth, permission probing,
  credential discovery, IAM privilege exploration, never-seen endpoints and parallel actors. Conditions can be static
  thresholds or robust z-scores against per-tenant baselines (median/MAD over 14 days, recomputed every 6 hours,
  static fallback while learning). Rules can also read derived fields (`derived.pathTemplate`, `derived.uaFp`,
  `derived.uaClass`, `derived.netblock`, `derived.credential`). Seven `VGL-BHV-*` rules ship **disabled** until tuned;
  existing organizations receive new seed rules automatically (new rule ids only — edits are never overwritten).
  Migration `0011`.
- Campaign intelligence, phase 3 — cross-entity campaign correlation (`VIGIL_CORRELATION_MODE=campaign`, default
  `legacy`; per-organization override in tenant settings). Findings are scored against open incidents that share an
  entity: a shared identity, access key, uncommon IP or rare resource links on its own; shared client fingerprint,
  network block, ASN, overlapping targets and timing only link when they add up and come from at least two kinds of
  evidence. Entities used by many actors (shared NAT, CDN, common browsers) and approved `shared_infrastructure`
  knowledge never link. A finding that ties existing campaigns together merges them only above a higher bridge
  threshold. Every link stores its scored reasons (`GET /incidents/{id}/links`); analysts can merge
  (`POST /incidents/{id}/merge`), split (`POST /incidents/{id}/split`) and reject links
  (`POST /incident-links/{id}/reject`, optionally marking the linking entity as shared infrastructure). Dry-run
  comparison before switching modes: `POST /correlation/replay`. New alert event `incident.campaign_expanded`.
  Related-incident lookup for agents now matches any involved entity. Migration `0012`.
- Campaign intelligence, phase 4 — campaign reconstruction. Incidents carry a kill-chain **stage** (furthest stage
  reached with a successful event) and **attempted stage**; reaching credential access/discovery raises severity to at
  least high, lateral movement or later to critical, with a new `incident.stage_advanced` alert. New read endpoints
  `GET /incidents/{id}/campaign` (deterministic summary), `/graph` and `/timeline`. The incident workspace gains a
  campaign overview with a stage bar, an actor swim-lane timeline, an entity graph with a list view, and a "Why
  linked" panel with reject / split / merge. The incident list shows kind, stage and actor count and filters by kind.
  Campaign incidents need several actors of one kind (≥ 2 IPs, identities or keys). The demo organization uses
  campaign correlation and includes a distributed reconnaissance campaign. Migration `0013`.
- Campaign intelligence, phase 5 — evidence-grounded campaign investigation. New allowlisted, masked broker tools
  `get_campaign_graph`, `get_entity_links`, `get_campaign_timeline` and `get_behavior_profile` (triage gets the graph
  and behaviour profile). Investigation contract v2 adds observations, hypotheses (confidence, support, would
  confirm / refute), unknowns, evidence-backed ATT&CK techniques, objective, coordination and a behaviour-only
  automation assessment; v1 results remain accepted. Grounding now also rejects unretrieved events in any section,
  foreign correlation links, speculation stated as fact, unknown technique ids and naming a model, vendor or agent
  framework. Prompt version `2026-12-03.1`; existing agent definitions are upgraded automatically (model, budgets and
  tool choices kept, campaign tools added). The verdict panel shows Observed / Hypothesised / Unknown side by side.
- Campaign intelligence, phase 6 — exposure and attack paths. Opt-in, read-only configuration inventory per cloud
  connection (GCP Cloud Asset Inventory, AWS IAM GetAccountAuthorizationDetails, Azure Resource Graph), collected daily
  and on demand into immutable snapshots (migration `0014`). Permissions are reduced to capability classes (secret
  read, data read/write, IAM admin, impersonation, credential creation, code execution, logging/network admin, key
  use); anything Vigil cannot evaluate marks a path uncertain. A bounded path engine shows what a campaign's identities
  could reach (e.g. impersonate a deployer, then administer the project), which hops the incident already exercised,
  the next plausible stage and the preventive control that cuts it. New **Exposure** page (public exposure, account
  admins, secret readers, indirect paths), incident **Attack paths** tab, endpoints `GET /exposure`,
  `GET /incidents/{id}/exposure`, `PATCH /cloud-connections/{id}/inventory`, `POST /cloud-connections/{id}/inventory/run`,
  and agent tool `get_exposure_paths` (prompt `2026-12-03.2`). Vigil never changes the cloud.
- Campaign intelligence, phase 7 — human-controlled response. Versioned, tenant-editable response playbooks (seeded:
  cut attack paths, contain compromised credentials, stop automated enumeration, reduce probing identities, remove
  public exposure, restore logging). Response plans per incident are drafted deterministically from playbooks,
  attack-path cut points and AI recommendations, with copy-ready `gcloud` / `aws` / `az` commands (validated and
  shell-quoted; Vigil never runs them). Analysts edit and submit; admins/owners approve, with a two-person rule for
  critical incidents. People mark steps done; Vigil verifies them from logs or a fresh configuration inventory and
  completes the plan. New permissions `response:write` (analysts and up) and `response:approve` (admins, owners),
  alerts `response.plan_awaiting_approval` and `response.step_overdue`, incident **Response** tab, migration `0015`.
- Optional offline ASN enrichment: mount an ip2asn TSV dataset with `VIGIL_IPINTEL_FILE`; Vigil never looks IPs up
  online.
- `vigil-admin backfill-entities [--since ISO] [--org SLUG]` and `vigil-admin compute-prevalence [--org SLUG]`.
- Member management: owners can add people, change roles and remove members under Settings → Members
  (`POST/PATCH/DELETE /api/v1/members`). New accounts get a one-time password shown once; existing accounts are
  linked without changing their password. Last-owner and self-demotion guards; all changes are audited.
- `vigil-admin add-member --email E --name N --role R [--org SLUG]` for adding members from the server.
- Incident alerts to Slack (incoming webhooks) and email (SMTP), configured by owners and admins under Settings →
  Notifications (`/api/v1/notification-channels`, new `notifications:write` permission). Alerts on new incidents and
  severity increases, per-channel minimum severity, optional entity redaction, send-test, delivery log, per-channel
  retries and flood control (`VIGIL_ALERT_CAP`, default 20 per 10 minutes, then one summary). Webhook URLs and SMTP
  passwords are stored encrypted and write-only. New settings: `VIGIL_ALERT_CAP`, `VIGIL_SLACK_WEBHOOK_HOSTS`.

## [0.1.0] - 2026-11-13

First public release.

### Added
- Control plane API (Hono, OpenAPI), Next.js dashboard, Python agent workers.
- Connector registry with GCP (live-tested), AWS, Azure, Datadog and New Relic connectors.
- Deterministic detection engine (rule DSL, sliding windows, Sigma import, replay), correlation into incidents.
- AI investigation through an allowlisted tool broker with masking and grounding validation; human approvals and
  knowledge base.
- Postgres row-level security per organization, encrypted credential store, hash-chained audit log.
- Docker Compose single-organization install with preflight, install, backup, restore, upgrade, rollback and
  diagnostics scripts.
- Open-source project files: Apache-2.0 `LICENSE` and `NOTICE`, `CONTRIBUTING.md` (DCO sign-off), `CODE_OF_CONDUCT.md`,
  `SECURITY.md`, `GOVERNANCE.md`, `MAINTAINERS.md`, issue/PR templates, `CODEOWNERS`, Dependabot, gitleaks config.
- Release pipeline: `.github/workflows/release.yml` builds multi-arch (amd64/arm64) images
  `ghcr.io/onelab-x/vigil-{api,web,agents}`, tagged `X.Y.Z` and `X.Y`, signed with cosign keyless, with SPDX SBOM
  attestations; release assets `compose.yaml`, `env.template`, `vigil-deploy-X.Y.Z.tar.gz`, `SHA256SUMS` (signed).
- CI: core/api tests against Postgres, typecheck, web build, agents pytest, shellcheck, compose validation, image pin
  check, gitleaks, DCO.
- Operator scripts: `--help` everywhere; release mode pulls images and verifies signatures with cosign when installed
  (`VIGIL_VERIFY_SIGNATURES=auto|require|off`); source mode builds via `deploy/compose.build.yaml`.
- `get.sh` clean-VM installer (release asset): installs Docker when missing (Ubuntu 22.04/24.04, Debian 12,
  RHEL/Alma/Rocky 9, Amazon Linux 2023), verifies the release bundle against `SHA256SUMS` (and its cosign signature when
  cosign is installed), installs into `/opt/vigil`, creates the first owner. Re-runs are idempotent; `--reset` backs up
  and moves the old install aside after a typed confirmation. Unattended installs write the one-time password to a
  root-only file instead of logs.
- `vigil` operator CLI: `status`, `logs`, `backup`, `restore`, `upgrade [--version X]`, `rollback`, `diagnostics`,
  `uninstall [--purge]`. Upgrades merge new `env.template` settings into `.env` without touching existing secrets.
- `install.sh --no-start` and `--password-file`; CI installer smoke test (`deploy/test/smoke-get.sh`).
- Built-in HTTPS: set `VIGIL_DOMAIN` (`get.sh --domain`) to run a pinned Caddy proxy on 80/443 with automatic
  Let's Encrypt, HTTP→HTTPS redirect and HSTS; `VIGIL_TLS_MODE=acme|custom|internal|off`. With TLS on, the web
  container is not published at all. Preflight checks ports 80/443 and that DNS points at this host (cloud metadata,
  no third-party IP service).
- Cloud quickstarts in `deploy/cloud/{aws,gcp,azure}`: cloud-init user data that installs a pinned, checksum-verified
  release, and Terraform examples (network, firewall with only 80/443 open, VM, encrypted disk, static IP, optional DNS)
  that attach the identity each connector uses — EC2 instance profile limited to `sts:AssumeRole` into `vigil-reader*`
  roles (IMDSv2, hop limit 2), GCE service account with `roles/logging.viewer`, Azure user-assigned managed identity with
  Monitoring Reader. No keys or secrets are created.
- Azure connector: `managed_identity` auth mode (tokens from the VM's Instance Metadata Service; optional user-assigned
  identity client id). Read-only; client secrets are refused in this mode.
- `docs/SELF_HOSTING.md` restructured: quick install, sizing, cloud guides, HTTPS, configuration reference generated
  from `env.template` comments (`deploy/release/gen-env-docs.py`, checked in CI), first login, first source, upgrades,
  backup **and restore** (incl. onto a new VM), rollback, uninstall, troubleshooting.

### Changed (for anyone running a pre-release source checkout)
- Docker Compose 2.24+ is required (was 2.20).
- `deploy/compose.yaml` references registry images (`VIGIL_IMAGE_REGISTRY`); local builds moved to
  `deploy/compose.build.yaml`. Source installs keep their `vigil/<service>` image names.
- Test fixtures, docs and the dev seed use documentation placeholders (`example-project`, `Example Security`) instead
  of real project identifiers. Existing local dev databases keep their old demo tenant; `pnpm db:seed` now creates
  tenant slug `example`.

[Unreleased]: https://github.com/OneLab-X/vigil/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/OneLab-X/vigil/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/OneLab-X/vigil/releases/tag/v0.1.0
