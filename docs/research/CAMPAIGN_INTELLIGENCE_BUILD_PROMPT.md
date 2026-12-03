# Build prompt — Vigil Campaign Intelligence (end to end, phased)

> Paste this whole file into a coding agent session at the repo root. It is self-contained. Run one phase per
> session / PR. Each phase ends with its acceptance checks green before the next phase starts.

---

## 0. Context and ground rules (read before every phase)

### 0.1 What you are building

Vigil today: connectors → normalization (`CanonicalEvent`) → deterministic rule DSL (`packages/core/src/detection`)
→ findings → **single-key correlation** (`apps/api/src/services/detection.ts` `correlate()`: first non-empty of
`sourceIp | principal | resourceId | …`, 24 h window) → incident → AI triage/investigation through the tool broker
(`apps/api/src/services/broker.ts`) with a grounding validator (`packages/core/src/investigation/contract.ts`) →
human approval → knowledge.

Problem: autonomous / coordinated attackers spread one operation across many IPs, identities, tokens and time. Each
event looks benign; the *sequence across entities* is the signal. Today an attacker rotating 8 IPs produces 8
unrelated incidents, and nothing reasons about what they can reach next.

Goal — "understand the attack, not just the alert":

| # | Capability | Gap closed |
|---|---|---|
| P1 | Entity + feature foundation | No entity model, no path templates / UA fingerprints / network enrichment |
| P2 | Behavioural detection | Rules are count/threshold only; no tempo, regularity, enumeration, adaptive-retry signals; no baselines |
| P3 | Cross-entity campaign correlation | Single-key correlation; rotation defeats it; no "why linked" evidence |
| P4 | Campaign reconstruction | No entity graph, no kill-chain progression, no campaign UI |
| P5 | Evidence-grounded campaign investigation | Agents can't see the graph; contract doesn't separate observation / hypothesis / unknown; no objective assessment |
| P6 | Exposure & attack paths (predictive) | Vigil reads logs only — no IAM/config inventory, no reachability, no "next plausible stage" |
| P7 | Human-controlled defensive response | No playbooks, no structured preventive-control recommendations, no gated action workflow |
| P8 | Evaluation, false positives, CI gate | No labelled campaign scenarios, no merge-quality metrics, no FP controls for NAT/CDN/CI/pentest |
| P9 | Scale & operations | Correlation must be incremental, bounded, observable |
| P10 | Docs, positioning, release | Docs/wiki/roadmap/threat model don't describe any of this; marketing table is a strawman |

### 0.2 Non-negotiables (existing Vigil invariants — do not break)

1. **No LLM in detection or correlation.** P2 and P3 are deterministic, replayable, explainable. AI only investigates.
2. **Tenant isolation.** Every new table has `tenant_id`, RLS policy and grants in a new migration following
   `packages/db/migrations/0001_rls_and_grants.sql` patterns. All access through `withTenant(...)`.
3. **Never invent values.** Unknown fields stay `null`. Enrichment marks its source and version.
4. **Audit everything** state-changing via `audit(tx, …)` (hash-chained). Correlator merges/splits are audited with reasons.
5. **Agents hold no credentials.** New agent capabilities = new allowlisted broker tools returning masked data.
6. **Read-only cloud access.** Inventory connectors (P6) use least-privilege read roles, keyless where supported.
   No write permission is requested anywhere in this plan. Automatic remediation remains a non-goal (ARCHITECTURE §1).
7. **Grounding.** Every AI claim cites stored evidence; validator rejects uncited events/entities/links.
8. **Backward compatibility.** Existing incidents, rules, APIs and tests keep working. New correlation ships behind
   `CORRELATION_MODE=legacy|campaign` (default `legacy` until P8 gate passes, then flip default in P10).
9. **Repo conventions.** TypeScript strict, Zod at boundaries, Hono routes with OpenAPI, Drizzle schema in
   `packages/db/src/schema.ts` + numbered SQL migration, vitest tests in `packages/core/test` / `apps/api/test`,
   pytest in `services/agents/tests`. Commits signed off (`git commit -s`, DCO). One branch + PR per phase
   (`feat/campaign-p<N>-<slug>`). Update `CHANGELOG.md` each PR.

### 0.3 Before writing code in any phase

- Re-read the files named in that phase; confirm the assumptions below still hold. If they don't, adapt and say so
  in the PR description.
- Run `pnpm -r test` and the agents' pytest first; record the baseline.
- Write tests first for the deterministic parts (fixtures → expected output).

### 0.4 Global definitions

- **Entity**: typed, normalized identifier. Types: `ip`, `cidr24`, `asn`, `principal`, `access_key`, `session`,
  `user_agent_fp`, `path_template`, `resource`, `account`, `domain`, `trace`.
- **Strong link**: one shared high-specificity entity (principal, access_key, session, rare resource) between findings
  within the window → merge.
- **Weak link**: shared low-specificity feature (ua_fp, asn, cidr24, path_template sequence, timing signature).
  Merge only when combined weighted score ≥ threshold.
- **Campaign**: set of findings/events linked by strong or sufficiently-scored weak links. Represented as an
  incident (case stays the unit of work) with `correlation_key = campaign:<uuid>`.
- **Link evidence**: persisted record of *why* two nodes were joined (entity, weight, event ids, rule). This is the
  explanation shown to analysts and the grounding source for AI.

---

## Phase 1 — Entity & feature foundation

**Goal:** every event yields typed entities and derived features, persisted and indexed, so P2/P3 can work.

**Read first:** `packages/core/src/types.ts`, `packages/core/src/normalize/*`, `apps/api/src/services/ingestion.ts`,
`packages/db/src/schema.ts` (`securityEvents`), `packages/core/src/masking.ts`.

**Build:**
1. `packages/core/src/entities/extract.ts` — pure `extractEntities(ev: CanonicalEvent): EntityRef[]`
   (`{ type, value, role: "actor" | "target" | "context" }`). Normalize: lowercase principals/emails, IPv6
   compression, strip query strings.
2. `packages/core/src/entities/path-template.ts` — `templatePath("/api/users/8812/orders/ab12…")` →
   `/api/users/{int}/orders/{hex}`. Rules: ints, UUIDs, hex ≥ 8, base64-ish tokens, emails, dates. Deterministic, tested.
3. `packages/core/src/entities/ua-fingerprint.ts` — stable hash of normalized UA (family + major version + OS + raw
   token order) + flag `ua_class: browser | sdk | cli | script | headless | ai_agent_declared | empty | other`.
   `ai_agent_declared` only from self-declared tokens (e.g. known agent/crawler UA strings kept in a versioned list);
   never infer "AI" otherwise.
4. Network enrichment, **offline only** (no outbound lookups from the customer install):
   - `packages/core/src/enrich/network.ts`: `cidr24`, IP class (private/reserved/public), optional ASN + org +
     `hosting|residential|mobile|vpn|tor|unknown` from a pluggable `IpIntelProvider`.
   - Default provider: none (fields `null`). Ship an adapter for a locally mounted, permissively licensed IP→ASN
     dataset (document licence in `NOTICE`), path via env `VIGIL_IPINTEL_PATH`. Record `enrichment_source` + version.
5. Persistence (migration `0010_entities.sql`):
   - `entities(id, tenant_id, type, value, first_seen, last_seen, event_count, attributes jsonb)`,
     unique `(tenant_id, type, value)`.
   - `event_entities(tenant_id, event_id, entity_id, role)` PK `(event_id, entity_id, role)`, index `(tenant_id, entity_id)`.
   - `security_events` new nullable columns: `path_template`, `ua_fp`, `ua_class`, `cidr24`, `asn`.
   - RLS + grants + retention cascade like `security_events`.
6. Ingestion: extract + upsert in the same transaction as the event insert; batch upserts; backfill script
   `apps/api/src/admin-cli.ts entities:backfill --since`.
7. Entity **prevalence**: nightly (and on demand) job computing per-tenant document frequency per entity
   (`distinct actors seen with this entity / total actors`, 7-day window) stored in `entities.attributes.prevalence`.
   P3 uses this to down-weight shared NAT, common UAs, CDN egress.
8. Masking: new fields go through existing masking policy before reaching agents.

**Tests:** template/UA/enrichment unit tests with ≥ 30 table cases; ingestion test asserting entities created and
RLS isolation (tenant B cannot read tenant A entities); backfill idempotency.

**Acceptance:** all fixtures in `fixtures/scenarios.ts` ingest with entities; ingest throughput regression ≤ 15 %
(measure with existing operations latency metrics); no outbound network calls added.

**As built (feat/campaign-p1-entities) — later phases use this, not the plan above where they differ:**
- `security_events` is immutable for the app role (`REVOKE UPDATE`), so **no new columns** were added there. Derived
  features are entities: `path_template`, `user_agent_fp` (attributes `ua_class`, `family`), and the IPv4 /24 / IPv6
  /48 entity type is named **`netblock`** (not `cidr24`).
- **Linked per event** (`event_entities`): `ip`, `principal`, `access_key`, `user_agent_fp`, `path_template`,
  `resource`. **Derived, not linked** (`link: false`, counted only): `netblock`, `asn` (reach events via the `ip`
  entity's `attributes.netblock` / `attributes.asn`, both indexed) and `account` (use the event row). This cut link
  volume ~40 %.
- `access_key` value = `<kind>:<sha256 prefix>` (`aws_access_key`, `aws_session_key`, `gcp_sa_key`); normalizers put
  `normalized.credential = { kind, id_hash, hint }` outside redaction. `session` and `trace` entities were not built.
- Prevalence lives in `entities.attributes.prevalence` (`ratio` null while the tenant has < 20 actors — "cold").
  Job `entity_prevalence`, scheduled per tenant per 6-hour bucket.
- Measured ingest overhead on a dev laptop (4k synthetic HTTP events): **~19 %**, above the 15 % budget. Remaining
  cost is the ~4 link rows per event; revisit in Phase 9 (e.g. partitioning or async linking).

---

## Phase 2 — Behavioural detection engine

**Goal:** detect *how* an actor behaves (tempo, regularity, breadth, adaptation, parallelism) — the signature of
automation — without claiming which tool or model is behind it.

**Read first:** `packages/core/src/detection/{dsl,engine,seed-rules,sigma}.ts`, `apps/api/src/services/detection.ts`.

**Build:**
1. `packages/core/src/behavior/features.ts` — pure functions over an actor's events in a window (actor = configurable
   key: ip | principal | access_key | ua_fp | session):
   - `request_rate` (per min), `burstiness`, **inter-arrival coefficient of variation** (low CV = machine-regular),
     median think-time between dependent requests.
   - `path_breadth` (distinct path templates), `enumeration_score` (monotone/sequential ids within a template,
     wordlist-like segments), `not_found_ratio`, `forbidden_ratio`.
   - `adaptive_retry`: count of 401/403/4xx followed within N s by a *mutated* request to the same template
     (changed method, header-derived UA, parameter set, or adjacent id). Strong automation signal.
   - `method_diversity`, `error_then_success` transitions, `new_endpoint_rate` vs tenant baseline.
   - `parallelism`: distinct actors hitting the same template set in overlapping windows with similar timing (feeds P3).
   - Identity/cloud: `api_breadth` (distinct cloud API actions), `permission_probe_ratio` (AccessDenied share),
     `credential_discovery` (reads of secret stores, metadata endpoints, key listing), `privilege_exploration`
     (Get/List on IAM policy APIs, simulate-policy calls).
2. Baselines (`behavior_baselines` table, migration `0011`): per tenant × feature × scope (template, principal
   class, service) rolling median/MAD over 14 days; robust z-score. Cold start: fall back to static thresholds,
   mark `baseline_state: cold`.
3. DSL: add `kind: "behavior"` to `DetectionQuerySchema`:
   `{ kind: "behavior", actor: fieldRef, where?, windowMinutes, features: [{ name, op: "gt"|"lt"|"z_gt", value }],
   minMatched: int }`. Engine computes only requested features. Hit `details` must include every feature value,
   baseline used, and contributing event ids (capped). Sigma import ignores this kind (document).
4. Seed rules (`VGL-BHV-*`, disabled-by-default flag off for new installs only after P8 tuning; enabled in demo):
   automated API enumeration; adaptive probing after denial; machine-regular credential stuffing; cloud permission
   probing (many AccessDenied across distinct APIs); credential discovery sweep; privilege exploration; low-and-slow
   enumeration (long window, low rate, high breadth). Each with MITRE mapping (Reconnaissance T1595.*, Discovery
   T1580/T1526/T1087.004/T1069.003, Credential Access T1552.005/T1110.*, Privilege Escalation T1098.*).
5. Replay: behaviour rules work with existing rule replay/versioning; results deterministic for same input.

**Tests:** feature unit tests with synthetic sequences (regular vs human-jittered timing; sequential vs random ids;
403 → mutated retry); engine tests for the new DSL kind; replay determinism test.

**Acceptance:** on synthetic "agent recon" fixtures each `VGL-BHV-*` rule fires with explainable details; on
synthetic human browsing + SDK traffic fixtures they don't; rule evaluation time increase ≤ 25 % at 100k events/run.

**As built (feat/campaign-p2-behavior):**
- DSL: `{ kind: "behavior", actor, where?, windowMinutes ≤ 1440, minEvents (default 10), features: [{ name, op:
  gte|lte|gt|lt|z_gte, value, fallback?, required? }], minMatched? (default all) }`. Windows are epoch-aligned tumbling
  buckets (same dedup model as other kinds); hits carry every feature value, each condition's result and the baseline
  used. Rules may reference `derived.pathTemplate|uaFp|uaClass|netblock|credential` (lazy, memoized per distinct value).
- 26 features in `packages/core/src/behavior/features.ts`. `parallel_actors` (Jaccard ≥ 0.5 over target sets, ≥ 3
  targets, cap 500 actors/window) is computed in P2 and is an input P3 can reuse.
- Baselines: `behavior_observations` (≤ 200 actors per scope/feature/window, actor stored as a hash) →
  `behavior_baselines` (median/MAD, 14 days) via job `behavior_baseline` every 6 h; cold (< 50 samples) ⇒ `fallback`.
  Scope = `actor|window|hash(where)` (`behaviorScope`).
- Detection loads events from the start of the window containing `window.start` so behaviour windows are complete;
  extra events go to behaviour rules only. Finding `details` now follow the latest evaluation on dedup conflict.
- Seven `VGL-BHV-*` seeds ship disabled; the demo seed enables them. `syncAllSeedRules` (worker start) adds new seed
  rule ids to existing tenants without touching existing ones. Sigma import ignores the behaviour kind.
- Fixtures: `buildBehaviorScenarios()` — 7 attacks + 6 benign traps (human browsing, SDK 429 backoff, uptime monitor,
  CI deploy, IAM audit, pagination); all 13 behave as labelled. On the original replay scenarios the only behaviour
  hit is VGL-BHV-003 on the brute-force scenario.
- Measured: 7 behaviour rules ≈ 420 ms per 100k events vs ≈ 150 ms for the 15 classic rules (+~280 %, ≈ 4 µs/event),
  far above the 25 % relative budget because the classic rules are cheap counters; absolute cost is small next to
  loading 100k rows. Revisit in Phase 9 (shared per-actor grouping across behaviour rules).

---

## Phase 3 — Cross-entity campaign correlation

**Goal:** replace single-key correlation with a scored entity-link graph that merges distributed activity into one
campaign and records why.

**Read first:** `apps/api/src/services/detection.ts` (`correlate`, `primaryEntity`, suppression), incidents routes,
notifications enqueue, `broker.ts` `get_related_incidents` (uses `correlationKey like`).

**Build:**
1. `packages/core/src/correlation/` (pure, no DB):
   - `linkScore(a: FindingNode, b: FindingNode, ctx): { score, reasons: LinkReason[] }`.
   - Weights table (versioned, config-overridable per tenant): strong — principal, access_key, session, rare resource
     (prevalence < p); weak — ua_fp (weight × (1 − prevalence)), asn (hosting > residential), cidr24, shared
     path-template **sequence** (Jaccard / LCS over ordered templates), timing signature (similar CV + rate band),
     same target set, same behaviour-rule family, credential seen from multiple IPs.
   - IDF-style suppression: entities above prevalence ceiling contribute 0; private/reserved IPs never link across
     accounts; known-shared infrastructure from approved knowledge (`kind: shared_infrastructure`, new) contributes 0.
   - Clustering: incremental union-find over links with `score ≥ MERGE_THRESHOLD` inside `CAMPAIGN_WINDOW` (default
     72 h, configurable), with **anti-chaining guard**: a merge that would join two existing campaigns requires
     score ≥ `BRIDGE_THRESHOLD` (higher) and is recorded as `bridge`.
   - Max campaign size cap; beyond it, open a child campaign linked as `continuation_of`.
2. Schema (migration `0012_campaigns.sql`):
   - `incidents` add `kind text default 'single'` (`single|campaign`), `campaign_score real`, `stage text`.
   - `incident_entities(tenant_id, incident_id, entity_id, role, first_seen, last_seen, event_count)`.
   - `incident_links(id, tenant_id, incident_id, from_node, to_node, node_type finding|entity, score, reasons jsonb,
     event_ids jsonb, created_by 'correlator'|'analyst', created_at)`.
   - `correlation_decisions(id, tenant_id, incident_id, action merge|split|bridge|reject, actor, reason, details,
     created_at)` — audit-friendly history.
3. `apps/api/src/services/correlation.ts`: `correlateCampaigns(tx, tenantId, findingIds)` used when
   `CORRELATION_MODE=campaign`; legacy `correlate` untouched. Preserve: suppression by knowledge, triage enqueue on
   new incident, notifications on create/severity raise; add `incident.campaign_expanded` notification when an
   incident gains a new actor entity.
4. Analyst control (RBAC: analyst+): API to **merge** two incidents, **split** findings out, **reject a link**
   (becomes negative knowledge `kind: not_related` that blocks the same entity pair). All audited, all replayable.
5. Fix `get_related_incidents` to use `incident_entities` instead of `correlationKey like`.
6. Replay endpoint: re-run correlation over a window in dry-run mode returning proposed campaigns + diff vs current.

**Tests:** pure scoring/clustering tests; scenario tests (8 rotating IPs + shared UA fp + same template sequence → 1
campaign; 2 unrelated users behind one corporate NAT → 2 incidents; CI runner pool → no merge when marked shared
infrastructure; bridge guard prevents chain-merge of 3 unrelated campaigns via one common UA); API tests for
merge/split/reject + audit rows; RLS tests on new tables.

**Acceptance:** legacy mode output byte-identical to before on existing tests; campaign mode passes P3 scenarios;
every campaign link has ≥ 1 reason with event ids.

**As built (feat/campaign-p3-correlation):**
- Pure core in `packages/core/src/correlation/`: `scoreLink`, `assignFinding` (attach / bridge / new + `considered`
  list), `clusterFindings` (same incremental algorithm, used by dry-run replay and later by P8 evaluation),
  `CorrelationConfigSchema` (thresholds 1.0 merge / 1.5 bridge, 72 h window, 500-finding cap, prevalence ceiling 0.2,
  cold factor 0.6). Strong: principal, access_key, ip with prevalence < 0.02 or unknown (keeps legacy same-IP
  behaviour), resource with prevalence < 0.05. Weak: ip (shared), user_agent_fp (×0.5 for browsers), netblock, asn,
  resource, path_template, target overlap (Jaccard ≥ 0.5 over path templates / `action:` targets, ≥ 3 each), timing
  (CV within 0.15, rate within 1.5×). Weak-only merges need ≥ 2 kinds. `same_rule` adds weight but is not evidence.
- Candidates = open, unmerged incidents sharing ≥ 1 entity (via `incident_entities`) within the window, max 50.
  Campaign incidents use `correlation_key = campaign:<id>`; `kind` becomes `campaign` at ≥ 2 actor identities.
- Tables: `incident_entities`, `incident_links` (reasons + `correlation_version`, rejections), append-only
  `correlation_decisions`; `incidents.kind | campaign_score | campaign (aggregate json) | merged_into`.
- Legacy mode is unchanged in grouping but now also writes `incident_entities` and a `legacy` link per finding, so
  related-incident lookup and a later mode switch work.
- Analyst rejection blocks an entity via approved `shared_infrastructure` knowledge (needs `knowledge:approve`).
  Pair-level "not related" knowledge was not built; split-without-block is the alternative.
- Data on cold tenants: NAT-shared IPs still link (as in legacy) until prevalence warms up (≥ 20 actors).

---

## Phase 4 — Campaign reconstruction (timeline, graph, progression)

**Goal:** analysts see one coherent story: who/what, in which order, how far it got.

**Read first:** `apps/web/src/app/incidents/[id]/page.tsx`, `apps/web/src/components/{event-drawer,ui}.tsx`,
incidents routes, wiki `Incidents.md`.

**Build:**
1. Kill-chain stage model in `packages/core/src/campaign/stages.ts`: map MITRE tactics to ordered stages
   (Reconnaissance → Resource Development → Initial Access → Execution → Persistence → Privilege Escalation →
   Defense Evasion → Credential Access → Discovery → Lateral Movement → Collection → Exfiltration → Impact).
   `campaignStage` = furthest stage with ≥ 1 *successful* event (status success / 2xx); separate `attemptedStage`.
   Stage escalation raises severity per a documented table and fires `incident.stage_advanced` notification.
2. API: `GET /api/v1/incidents/:id/graph` (nodes: entities + findings + resources, edges: links with reasons;
   paginated, capped, masked per role) and `GET /api/v1/incidents/:id/timeline` (events + findings grouped by stage,
   actor lanes, gaps). OpenAPI documented.
3. Campaign summary (deterministic, no LLM): actors count, IPs/ASNs, identities, targets, first/last seen, stage,
   success vs attempt counts, top behaviour features.
4. UI on incident detail (Next.js, existing design system, both themes):
   - **Campaign header**: stage progress bar (attempted vs achieved), actor/infra counts, score.
   - **Graph tab**: force/layered graph (entities ↔ findings ↔ targets), filter by entity type, click node → event
     drawer; edge hover shows link reasons.
   - **Timeline tab**: swimlanes per actor, colored by stage, success markers.
   - **Why linked panel**: list of links with reasons + evidence events; analyst actions merge/split/reject (P3 API).
   - Incidents list: badge `campaign`, actor count, stage column, filter.
   - Accessibility: keyboard navigation for graph list-view fallback; WCAG AA contrast.
5. Update wiki screenshots script `scripts/wiki/capture-screenshots.mjs` with campaign demo.
6. Demo seed (`apps/api/src/demo-seed.ts`): add a distributed autonomous-recon campaign scenario using RFC 5737 IPs.

**Tests:** stage computation unit tests; API tests (shape, RLS, masking for viewer role, caps); web component tests or
Playwright e2e on demo seed: open campaign → graph renders → reject a link → audit entry appears.

**Acceptance:** demo campaign readable end to end without AI; graph API p95 < 500 ms for 2k nodes.

**As built (feat/campaign-p4-reconstruction):**
- `packages/core/src/campaign/`: 14 stages (ATT&CK tactic order incl. command and control), `stageOfTactic` (names,
  slugs, TA ids), `campaignStage` (attempted vs achieved), `stageSeverityFloor` (credential access/discovery → high,
  lateral movement+ → critical), `summarizeCampaign`. Success = any of the finding's *own* sampled events with
  2xx/3xx or status success. `incidents.stage | attempted_stage` (migration 0013); `refreshStage` runs after every
  correlation, merge and split.
- `incidents.kind = campaign` now means ≥ 2 actors of one kind (`isMultiActor`), not "ip + principal".
- Read models: `/incidents/{id}/campaign | graph | timeline`. Graph caps 200 detections / 300 entities (`truncated`),
  derived netblock/asn edges via ip attributes, `linking` marks link-reason entities. Timeline caps 2,000 events and
  40 lanes (rest → "other"), lanes in first-seen order, gaps > 1 h. Measured < 35 ms on the demo; not measured at 2k
  nodes (the caps keep responses bounded).
- UI: `apps/web/src/components/campaign.tsx` — hand-drawn SVG (layered graph, swim lanes), no new dependency;
  stage colour in four bands with labels/legend (colour is never the only cue); keyboard-selectable graph nodes;
  list fallbacks for graph and timeline.
- Link reasons carry `entity.label` (client family, ASN org) so explanations are readable.
- VGL-BHV-001 MITRE mapping narrowed to Reconnaissance (T1530 Collection would have pushed plain enumeration to a
  late stage and critical severity). Tenants that already have the old row keep it until edited.
- Demo: `buildDemoCampaign()` (8 rotating IPs enumerate, then a service account from one of those IPs explores IAM
  and reads secrets) → one campaign incident at stage discovery; demo tenant runs `correlation.mode = campaign`.
  Screenshot script adds 30–32 campaign shots (images not regenerated here).

---

## Phase 5 — Evidence-grounded campaign investigation

**Goal:** AI explains the campaign, maps techniques, hypothesises objectives — every statement tied to evidence,
with explicit separation of observed / inferred / unknown.

**Read first:** `packages/core/src/investigation/contract.ts`, `services/agents/vigil_agents/{agent,contract,prompts}.py`,
`apps/api/src/services/{broker,investigation}.ts`, `docs/AI_DATA_HANDLING.md`.

**Build:**
1. New broker tools (masked, size-capped, role-allowlisted, audited): `get_campaign_graph`, `get_entity_links`
   (reasons + event ids), `get_behavior_profile` (feature values + baselines for an actor), `get_campaign_timeline`,
   and in P6 `get_exposure_paths`. Add to `ROLE_TOOLS.investigation_analyst`; triage gets graph + profile only.
2. Contract v2 (`InvestigationContractSchema` versioned, v1 still accepted for existing runs):
   - `observations[]` — `{ statement, event_ids[] (≥1), entity_ids[] }` (confirmed facts only).
   - `hypotheses[]` — `{ statement, confidence, supporting_event_ids[], supporting_link_ids[], would_confirm,
     would_refute }`.
   - `unknowns[]` — `{ question, why_unknown, data_needed }`.
   - `techniques[]` — `{ mitre_id, name, evidence_event_ids[] }`; IDs validated against a bundled ATT&CK id list.
   - `objective_assessment` — `{ likely_objectives[], basis (link to hypotheses), stage, confidence }`.
   - `campaign_assessment` — `{ coordinated: yes|likely|no|unknown, actor_count, basis_link_ids[] }`.
   - `automation_assessment` — behaviour-based only (`machine_like | human_like | mixed | unknown`) citing feature
     values; **must not** name a model/vendor/framework (validator rejects).
3. Grounding validator extension: link ids must exist and belong to the incident; technique evidence events must be
   seen in this run; entity values in statements must appear in seen events/links; hypotheses may not be phrased as
   observations (lint: hedge-free statements with no event ids → reject); unknowns required when verdict is
   `inconclusive|needs_more_data`.
4. Prompts (versioned in `prompts.py`): campaign-aware investigation prompt; instruct to call graph/links first,
   then drill into events; abstain when evidence insufficient.
5. UI: investigation panel shows three columns Observed / Hypothesised / Unknown, each item linking to evidence;
   technique chips; objective card with confidence.
6. Data handling doc updated: what new data reaches models, masking applied.

**Tests:** pytest for contract v2 parsing + provider adapters; TS tests for validator (fabricated link id, uncited
technique, model-name attribution, hypothesis-as-fact → rejected); broker allowlist tests; e2e scripted agent run on
demo campaign producing a valid v2 contract.

**Acceptance:** on the eval set (P8) grounding-violation rate 0 for accepted verdicts; fabricated-evidence injection
tests all rejected.

**As built (feat/campaign-p5-investigation):**
- Broker tools return `{field, value}` for identities so the per-run masker tokenizes them like event fields; masked
  runs verified to leak no IPs/identities from any of the four tools. `get_entity_links` returns three sample events per
  link (counted as retrieved, so they can be cited). `get_campaign_timeline` samples evenly across the span (≤ 300).
- Contract v2 = v1 + `contract_version: 2`, `observations`, `hypotheses`, `unknowns`, `techniques`, `objective_assessment`
  (`basis_hypotheses` are indexes), `campaign_assessment` (`basis_link_ids`), `automation_assessment`
  (`cited_features` keyed by feature name). Schema union tries v2 first.
- ATT&CK validation uses a bundled curated parent-id list (`packages/core/src/investigation/attack.ts`, mirrored in
  Python) — a subset, not the full matrix; sub-techniques pass when the parent is listed.
- Hedge-word lint on observations; attribution lint on summary, hypotheses, objectives and automation basis, allowed
  when the name appears in a retrieved event's user agent. The Python worker enforces the same rules (except
  attribution) so the model can repair before submitting.
- Agent definitions upgrade on PROMPT_VERSION change: new version = latest + 1, keeping model, budgets, enabled flag
  and the tenant's tool removals, plus NEW_TOOLS.
- Not built: verifying that `cited_features` values equal what `get_behavior_profile` returned (names are validated,
  values are not).

---

## Phase 6 — Exposure & attack paths (predictive, evidence-based)

**Goal:** given what the campaign already touched, show what it can reach next and which preventive control cuts that
path — computed from real configuration, not AI speculation.

**Read first:** connector registry (`packages/core/src/connectors/{registry,types,gcp,aws,azure}.ts`),
`docs/THREAT_MODEL.md`, `deploy/cloud/README.md`, connector onboarding UI.

**Build:**
1. Inventory capability on the connector contract: `ConnectorDefinition.inventory?: { collect(ctx): AsyncIterable<Asset|Grant|Exposure> }`.
   Read-only APIs, least privilege, documented roles:
   - GCP: Cloud Asset Inventory (resources + IAM policies), role `roles/cloudasset.viewer` + `roles/iam.securityReviewer`.
   - AWS: IAM `GetAccountAuthorizationDetails`, Config/Resource Explorer, `SecurityAudit` managed policy.
   - Azure: Resource Graph + role assignments, `Reader`.
   Update onboarding UI + setup docs; inventory is opt-in per connection.
2. Asset graph (migration `0013_asset_graph.sql`): `assets`, `asset_edges` (`can_assume`, `has_permission(action,
   resource)`, `member_of`, `network_reachable`, `exposes_publicly`, `stores_secret_for`), snapshot versioning
   (`inventory_snapshots`), diff between snapshots.
3. Effective-permission evaluation (conservative): resolve policies → coarse capability classes
   (`read_data`, `write_data`, `iam_admin`, `compute_exec`, `secret_read`, `logging_admin`, `network_admin`).
   Where evaluation is uncertain (conditions, SCPs not visible), mark edge `uncertain` — never upgrade to certain.
4. Path engine (`packages/core/src/exposure/paths.ts`): bounded BFS from campaign-touched entities (compromised-
   candidate principals, keys, reached resources) to crown-jewel classes (tagged assets, secret stores, IAM admin,
   logging config, data stores). Returns ranked paths with each hop's evidence (policy/asset snapshot id).
5. **Next plausible stage** = first un-achieved hop on top paths, mapped to stage/technique. Labelled "reachable
   per configuration as of <snapshot time>", never "predicted".
6. Preventive controls: deterministic recommendation catalogue keyed by edge type (e.g. `can_assume` → restrict
   trust policy; `secret_read` → narrow secret IAM; `exposes_publicly` → remove public binding) with the exact
   resource and the hop it cuts. Shown on incident and on a standalone **Exposure** page (posture, not tied to an incident).
7. Broker tool `get_exposure_paths` (P5) so agents can reason over computed paths but not invent new ones.

**Tests:** policy-evaluation table tests per cloud with fixtures; path engine tests (cycle safety, depth cap,
uncertain propagation); connector inventory fixture tests; RLS tests.

**Acceptance:** demo seed shows "compromised key → can assume role → reads secret store" path with cut-point
recommendation; no write permission appears in any documented role; inventory failures degrade gracefully (feature
hidden, health reported).

**As built (feat/campaign-p6-exposure):**
- No `assets` / `asset_edges` tables: an `inventory_snapshots` row holds the reduced graph as JSON (assets with
  ancestor scopes, capability grants, trusts, memberships, public exposures, warnings); paths are computed on read.
  Last 10 snapshots per connection kept; a failed collection is recorded and the last good snapshot stays in use.
  `cloud_connections.inventory_enabled` (opt-in); job `inventory` daily per connection + on enable / run-now.
- Capability classes: read_data, write_data, secret_read, iam_admin, credential_create, impersonate, compute_exec,
  logging_admin, network_admin, key_admin. Classification is table-driven (GCP predefined roles + custom-role
  permissions, AWS action globs, Azure role names / actions). Unknown roles → no capability + warning.
- Uncertain: GCP conditions, unknown roles; AWS Condition / NotAction / NotResource / any Deny on the principal,
  wildcard resources, account-root trusts; Azure conditions. SCPs, permission boundaries, resource policies, org
  policies, deny assignments, Key Vault access policies and GCP group expansion are not evaluated (warnings).
- Engine: BFS ≤ 4 hops over memberships, trusts and impersonate/credential_create grants on principals; goals by
  asset kind (+ `crown-jewel` label/tag); best path per (start, target, goal), certain before uncertain. Campaign
  overlay marks hops achieved by identity, resource or observed capability (credential discovery → secret_read) and
  returns the next hop's stage and a provider-specific control.
- Azure principals are object ids (no Graph lookup), so they rarely match incident UPNs. AWS public exposure (bucket
  policies) not collected. Live adapters tested only against fakes of the APIs.

---

## Phase 7 — Human-controlled defensive response

**Goal:** turn findings into an actionable, approved response plan. Humans make every operational change.

**Read first:** approvals in incidents routes, governance routes, notifications, `docs/wiki/Agent-Governance.md`.

**Build:**
1. Playbooks: versioned, tenant-editable YAML/JSON (`response_playbooks` table) keyed by technique/stage/edge type.
   Steps = `{ title, why, exact_target (resolved from incident), risk_of_action, rollback, verify_by, owner_role }`.
   Seed playbooks: credential compromise, API enumeration, permission probing, public exposure, logging tampering.
2. Response plan on incident: generated deterministically from playbooks + P6 cut-points + AI `recommended_actions`
   (AI items tagged as AI, require evidence links). Analyst can accept/reject/edit each step; plan approval needs
   role `admin|owner` (configurable two-person rule for `critical`).
3. Execution model v1: **no automated execution.** Provide copy-ready CLI/console instructions per cloud
   (e.g. `gcloud`/`aws`/`az` commands) clearly marked for the human to run, plus "mark done" with verification
   check (re-query inventory/logs to confirm the change took effect).
4. Design (doc only, not built) for future authorised actions: separate write-scoped connector, per-action approval,
   dry-run, blast-radius preview, auto-rollback timer, kill switch — recorded in `docs/ARCHITECTURE.md` as deferred.
5. Containment suggestions as knowledge: after approval, propose `trusted_*`/`shared_infrastructure`/`not_related`
   knowledge entries to cut future noise.
6. Notifications: plan awaiting approval, step overdue.

**Tests:** plan generation determinism; approval RBAC + two-person rule; audit trail; verification check fixtures.

**Acceptance:** demo campaign → approved plan with cut-point steps and copy-ready commands; zero code path that
writes to customer cloud.

**As built (feat/campaign-p7-response):**
- Tables `response_playbooks` (versioned; seeds synced to existing tenants), `response_plans` (draft →
  pending_approval → approved → completed; rejected / superseded), `response_plan_steps`, append-only
  `response_plan_approvals` (migration 0015). Permissions `response:write` / `response:approve`.
- Playbook steps start accepted, AI recommendations start proposed (unaccepted proposals are dropped on submit).
  Regenerating supersedes an open plan; an approved plan blocks regeneration until completed.
- Two-person rule: critical incidents need 2 approvals from different people, the submitter excluded (setting
  `response.twoPersonForCritical`, default on). Approval sets due times by severity (4 h critical … 14 days info) and
  proposes a pending `lesson` knowledge entry.
- Verification: no_activity (60 min quiet window via `event_entities`), inventory_absent / public_absent (snapshot
  newer than the step; a new snapshot re-queues waiting verifications), manual (note). Re-check every 15 min for up
  to 2 days. Overdue alerts once per step.
- Commands: validated + POSIX-quoted; unknown values as `<PLACEHOLDERS>`; hostile values produce no command (tested).
  Accounts for the plan come from the incident's events (account entities are not linked per event).
- Not built: UI to edit playbooks (API only: `POST /response-playbooks`), ticketing integration, the deferred
  authorised-actions design (documented in ARCHITECTURE.md §3.G).

---

## Phase 8 — Evaluation, false positives and CI gate

**Goal:** prove the engine merges what should merge and nothing else, and keep it that way.

**Read first:** `packages/core/src/fixtures/{scenarios,synthetic}.ts`, evaluation page + API, `.github/workflows/ci.yml`.

**Build:**
1. Scenario generator `packages/core/src/fixtures/campaigns.ts` — parametrised, seeded, labelled
   (`ground_truth_campaign_id` per event):
   - Positive: distributed agentic recon (N IPs across hosting ASNs, shared UA fp, template sequence, adaptive
     retries); credential stuffing via rotating residential proxies; stolen access key used from new ASN then
     permission probing → secret read; low-and-slow enumeration over 3 days; multi-account spray with identity
     rotation; recon → initial access → privilege exploration chain.
   - Negative / FP traps: corporate NAT with 200 users; CDN/load-balancer egress IPs; CI runner pool hammering APIs;
     uptime monitors (perfectly regular timing); authorised pentest (allowlisted via knowledge); SDK retries with
     backoff; mobile carrier CGNAT; popular browser UA shared by everyone.
   - Mixed: attacker hiding inside benign NAT traffic.
2. Metrics (`packages/core/src/eval/campaign-metrics.ts`): pairwise precision / recall / F1 on event co-membership,
   **false-merge rate** (benign actors in attack campaigns), **fragmentation** (campaigns per true campaign), time to
   first campaign-level incident, behaviour-rule precision/recall, grounding violation rate (P5), stage accuracy.
3. CLI `pnpm eval:campaigns` → JSON + markdown report; surfaced on Evaluation page with history per engine version.
4. Tuning: weights/thresholds selected on a *dev* split, reported on a held-out *test* split (different seeds and
   parameters). Document chosen defaults and rationale.
5. CI gate: fail if F1 < 0.90, false-merge rate > 2 %, fragmentation > 1.3, or grounding violations > 0 on the test
   split (tune numbers once measured; commit them in config).
6. Real-data sanity: script to run campaign correlation in dry-run over a tenant's last 7 days and report merge stats
   without changing incidents — for design partners to validate before switching mode.

**Acceptance:** gate green in CI; report attached to PR; FP traps each produce zero merged campaign.

---

## Phase 9 — Scale and operations

**Goal:** campaign correlation stays fast, bounded and observable on a single-VM install.

**Build:**
1. Incremental correlation: only new findings + their entities' neighbourhoods are re-scored; cap neighbours per
   entity (drop highest-prevalence first); window-bounded queries with covering indexes on `event_entities`,
   `incident_entities`.
2. Job queue: correlation as its own job type after detection (idempotent per detection run), backpressure metrics.
3. Retention: entities/edges/baselines/inventory snapshots follow tenant retention; schedule the existing retention
   SQL function (closes roadmap item "Retention scheduling").
4. Operations page: correlation lag, links/minute, merges/splits, largest campaign, graph size, inventory freshness,
   baseline state, cost per campaign investigation.
5. Load test script: 1M events/day synthetic, 4 vCPU / 8 GiB — p95 detection+correlation per window < 60 s; DB size
   growth documented.
6. Backup/restore/upgrade scripts verified with new tables; migration rollback notes.

**Acceptance:** load test meets targets; `vigil diagnostics` includes new health checks.

---

## Phase 10 — Docs, positioning, release

**Build:**
1. Docs: `ARCHITECTURE.md` (pipeline now Observe → Detect → Correlate → Reconstruct → Investigate → Defend; data
   model; deferred authorised-actions design), `THREAT_MODEL.md` (inventory permissions, poisoning the correlator to
   merge/split, prompt injection via event fields into campaign reasoning, enrichment dataset trust), `ERD.md`,
   `AI_DATA_HANDLING.md`, `SELF_HOSTING.md` (env vars `CORRELATION_MODE`, `VIGIL_IPINTEL_PATH`, thresholds, inventory
   roles), `ROADMAP.md` statuses.
2. Wiki pages: Campaigns, Behavioural Detection, Exposure & Attack Paths, Response Plans; update Incidents,
   Detection Rules, AI Investigations, Evaluation; regenerate screenshots.
3. README positioning: lead with coordinated / autonomous campaigns; general claim = coordinated campaign detection
   (bots, compromised identities, human or AI-driven). Replace "traditional tools" strawman with honest comparison:
   SIEM/UEBA (Splunk, Sentinel, Google SecOps, Datadog), CNAPP attack paths (Wiz etc.), AI-SOC vendors — Vigil's
   edge = open-source, self-hosted, deterministic explainable correlation + grounded AI + human control.
   Never claim to identify a specific AI model or framework.
4. Flip `CORRELATION_MODE` default to `campaign` for new installs only; existing installs keep `legacy` until operator
   opts in; upgrade notes in `CHANGELOG.md`.
5. Release checklist: migrations tested on upgrade from v0.1.0, gate report, demo video/screenshot, version bump.

**Acceptance:** fresh `get.sh` install + demo seed shows a full campaign story (detect → campaign graph → grounded
investigation → attack path → approved response plan) with no manual DB steps.

---

## Per-phase PR template

```
## Phase N — <name>
### What changed
### Gaps closed (from §0.1 table)
### Invariants checked (§0.2 list, each ✓ with how)
### Tests added / baseline vs after
### Metrics (perf, eval where applicable)
### Deviations from the build prompt and why
### Follow-ups
```

## Ordering and dependencies

P1 → P2 → P3 → P4 → P5 are sequential. P6 depends on P1 (entities) and P3 (campaign-touched entities) and can run in
parallel with P4/P5. P7 depends on P4 and P6. P8 starts scenario generation alongside P2 and becomes the gate before
P10. P9 can start after P3.
