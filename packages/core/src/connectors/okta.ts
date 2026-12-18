import { createPrivateKey, randomUUID, sign, type KeyObject } from "node:crypto";
import { z } from "zod";
import type { CanonicalEvent, EventCategory, Severity } from "../types.js";
import { redactDeep } from "../redact.js";
import { httpError, withRetry } from "./retry.js";
import { assertSameOriginLink, scrubError, scrubSecrets } from "./secrets.js";
import { ConnectorError, type CheckpointStore, type CloudConnector, type ConnectionTestResult, type DiscoveredSource, type EventPage, type ListEventsQuery } from "./types.js";
import type { ConnectorDefinition, ConnectorRuntime, KnownSource } from "./registry.js";

/**
 * Okta System Log connector (identity provider). Read-only: Vigil calls GET /api/v1/logs and, for the permission
 * probe, GET /api/v1/users/me and /api/v1/users/{id}/roles (API-token mode only) plus the OAuth token endpoint.
 *
 * Org URLs are restricted to Okta-operated domains so a tenant-supplied URL cannot steer the authenticated client
 * to another host (custom domains front the same org, so the *.okta.com URL always works).
 */
export const OKTA_HOST_RE = /^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9-]{1,63})?\.(okta\.com|oktapreview\.com|okta-emea\.com|okta-gov\.com|okta\.mil|trexcloud\.com)$/;
export const OKTA_SOURCE = "okta_system_log";
export const OKTA_LOG_SCOPE = "okta.logs.read";
/** Admin roles that can read the System Log without being able to change anything. */
export const OKTA_READ_ONLY_ROLES = ["READ_ONLY_ADMIN", "REPORT_ADMIN"];

export type OktaAuthMode = "oauth_service_app" | "api_token";
export interface OktaConnectionConfig {
  orgUrl: string;
  authMode: OktaAuthMode;
  /** OAuth service app client id (oauth_service_app) */
  clientId?: string;
  /** key id registered on the service app; optional when the org has a single key */
  keyId?: string;
}
export interface OktaSecrets { privateKey?: string; apiToken?: string }

export function oktaOrigin(orgUrl: string): string {
  let u: URL;
  try { u = new URL(orgUrl); } catch { throw new ConnectorError("invalid Okta org URL"); }
  if (u.protocol !== "https:" || u.port || u.username || u.password || !OKTA_HOST_RE.test(u.hostname.toLowerCase())) {
    throw new ConnectorError("Okta org URL must be https://<org>.okta.com (or oktapreview.com / okta-emea.com / okta-gov.com)");
  }
  return `https://${u.hostname.toLowerCase()}`;
}

export function oktaKnownSources(): KnownSource[] {
  return [{
    sourceType: OKTA_SOURCE, name: "Okta System Log", filter: null, recommended: true, meta: { editableFilter: true },
    description: "Sign-ins, MFA, admin role grants, API tokens, policy and log-stream changes, ThreatInsight detections. Optional filter uses System Log syntax, e.g. eventType sw \"user.\"",
  }];
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const b64url = (b: Buffer | string) => Buffer.from(b).toString("base64url");

function loadKey(material: string): { key: KeyObject; alg: "RS256" | "ES256"; kid: string | null } {
  const text = material.trim();
  let key: KeyObject;
  let kid: string | null = null;
  try {
    if (text.startsWith("{")) {
      const jwk = JSON.parse(text);
      kid = typeof jwk.kid === "string" ? jwk.kid : null;
      key = createPrivateKey({ key: jwk, format: "jwk" });
    } else key = createPrivateKey(text);
  } catch { throw new ConnectorError("Okta private key is not a valid PEM or JWK private key"); }
  if (key.asymmetricKeyType === "rsa") return { key, alg: "RS256", kid };
  if (key.asymmetricKeyType === "ec") return { key, alg: "ES256", kid };
  throw new ConnectorError("Okta private key must be RSA or EC P-256");
}

/** Read-only Okta System Log connector with cursor paging and Okta rate-limit handling. */
export class OktaConnector implements CloudConnector {
  readonly provider = "okta" as const;
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  private pauseUntil = 0;
  private token: { value: string; scope: string[]; expiresAt: number } | null = null;

  constructor(
    private readonly cfg: OktaConnectionConfig,
    private readonly secrets: OktaSecrets,
    private readonly checkpoints?: CheckpointStore,
    rt: Partial<ConnectorRuntime> = {},
    private readonly opts: { sleep?: (ms: number) => Promise<void>; now?: () => number } = {},
  ) {
    this.base = oktaOrigin(cfg.orgUrl);
    if (cfg.authMode === "api_token" && !secrets?.apiToken) throw new Error("Okta API token required");
    if (cfg.authMode === "oauth_service_app" && (!cfg.clientId || !secrets?.privateKey)) throw new Error("Okta client ID and private key required");
    this.fetchImpl = rt.fetch ?? fetch;
  }

  private get secretValues() { return [this.secrets.apiToken, this.secrets.privateKey, this.token?.value]; }
  private scrub = (m: string) => scrubSecrets(m, this.secretValues);
  private now = () => (this.opts.now ?? Date.now)();
  get accountRef() { return new URL(this.base).hostname; }

  async connect(): Promise<void> {}

  /** client_credentials + private_key_jwt. DPoP-bound service apps are reported with a clear error (not supported yet). */
  private async accessToken(): Promise<string> {
    if (this.token && this.token.expiresAt - 60_000 > this.now()) return this.token.value;
    const { key, alg, kid } = loadKey(this.secrets.privateKey!);
    const aud = `${this.base}/oauth2/v1/token`;
    const iat = Math.floor(this.now() / 1000);
    const header = { alg, typ: "JWT", ...((this.cfg.keyId || kid) ? { kid: this.cfg.keyId || kid } : {}) };
    const claims = { iss: this.cfg.clientId, sub: this.cfg.clientId, aud, iat, exp: iat + 300, jti: randomUUID() };
    const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
    const sig = sign("sha256", Buffer.from(input), alg === "ES256" ? { key, dsaEncoding: "ieee-p1363" } : key);
    const body = new URLSearchParams({
      grant_type: "client_credentials", scope: OKTA_LOG_SCOPE,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: `${input}.${b64url(sig)}`,
    });
    const r = await this.fetchImpl(aud, { method: "POST", body, signal: AbortSignal.timeout(30_000), headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" } });
    const text = await r.text();
    if (!r.ok) {
      let err: { error?: string; error_description?: string } = {};
      try { err = JSON.parse(text); } catch { /* not JSON */ }
      if (err.error === "invalid_dpop_proof" || err.error === "use_dpop_nonce" || r.headers.get("dpop-nonce")) {
        throw new ConnectorError("this Okta service app requires DPoP, which Vigil does not support yet: in the app's General settings, clear \"Require Demonstrating Proof of Possession (DPoP) header in token requests\"", r.status);
      }
      throw httpError(r.status, `token request failed: ${err.error ?? ""} ${err.error_description ?? text}`.trim());
    }
    const tok = JSON.parse(text) as { access_token?: string; expires_in?: number; scope?: string; token_type?: string };
    if (!tok.access_token) throw new ConnectorError("Okta token response had no access_token");
    if (tok.token_type && tok.token_type.toLowerCase() === "dpop") throw new ConnectorError("Okta issued a DPoP-bound token; clear the DPoP requirement on the service app");
    this.token = { value: tok.access_token, scope: (tok.scope ?? "").split(/\s+/).filter(Boolean), expiresAt: this.now() + (tok.expires_in ?? 3600) * 1000 };
    return this.token.value;
  }

  private async authHeader(): Promise<string> {
    return this.cfg.authMode === "api_token" ? `SSWS ${this.secrets.apiToken}` : `Bearer ${await this.accessToken()}`;
  }

  private async get<T>(pathAndQuery: string, opts: { retry?: boolean } = {}): Promise<{ body: T; headers: Headers }> {
    const doSleep = this.opts.sleep ?? sleep;
    try {
      return await withRetry(async () => {
        const wait = this.pauseUntil - this.now();
        if (wait > 0) await doSleep(Math.min(wait, 60_000));
        const r = await this.fetchImpl(`${this.base}${pathAndQuery}`, {
          method: "GET", signal: AbortSignal.timeout(60_000),
          headers: { authorization: await this.authHeader(), accept: "application/json" },
        });
        // Okta limits are per org and endpoint; reset is epoch seconds. Pause proactively when the window is spent.
        const remaining = r.headers.get("x-rate-limit-remaining");
        const resetEpoch = Number(r.headers.get("x-rate-limit-reset"));
        const resetIn = Number.isFinite(resetEpoch) && resetEpoch > 0 ? Math.max(1, Math.min(60, resetEpoch - Math.floor(this.now() / 1000))) : null;
        if (remaining === "0" && resetIn) this.pauseUntil = this.now() + resetIn * 1000;
        if (r.status === 401 && this.cfg.authMode === "oauth_service_app") this.token = null;
        if (!r.ok) throw httpError(r.status, await r.text(), r.headers.get("retry-after") ?? (r.status === 429 && resetIn ? String(resetIn) : null));
        return { body: (await r.json()) as T, headers: r.headers };
      }, { retries: opts.retry === false ? 0 : 5, sleep: this.opts.sleep });
    } catch (e) { throw scrubError(e, this.secretValues); }
  }

  private logsQuery(o: { since: string; until?: string; limit: number; filter?: string | null; after?: string | null }): string {
    const p = new URLSearchParams({ since: o.since, sortOrder: "ASCENDING", limit: String(o.limit) });
    if (o.until) p.set("until", o.until);
    const f = o.filter?.trim();
    if (f) {
      if (f.length > 1000) throw new ConnectorError("Okta filter too long");
      p.set("filter", f);
    }
    if (o.after) p.set("after", o.after);
    return `/api/v1/logs?${p.toString()}`;
  }

  async testConnection(): Promise<ConnectionTestResult> {
    const res: ConnectionTestResult = {
      ok: false, provider: "okta", accountRef: this.accountRef, principal: null,
      credentialType: this.cfg.authMode === "api_token" ? "api_token (SSWS)" : "oauth_service_app (private_key_jwt)",
      checks: [], readOnly: true, warnings: [], errors: [], sampleReadOk: false, testedAt: new Date(this.now()).toISOString(),
    };
    if (this.cfg.authMode === "oauth_service_app") {
      try {
        await this.accessToken();
        res.principal = `service app ${this.cfg.clientId}`;
        for (const s of this.token!.scope) res.checks.push({ permission: s, granted: true, required: s === OKTA_LOG_SCOPE, excessive: s === OKTA_LOG_SCOPE ? undefined : true });
        if (!this.token!.scope.includes(OKTA_LOG_SCOPE)) res.checks.push({ permission: OKTA_LOG_SCOPE, granted: false, required: true });
        res.warnings.push("Okta does not let Vigil read a service app's admin roles with okta.logs.read alone: assign it only the Read-only Administrator role.");
      } catch (e) {
        res.checks.push({ permission: OKTA_LOG_SCOPE, granted: false, required: true });
        res.errors.push(this.scrub(`token request failed: ${(e as Error).message}`));
        return res;
      }
    } else {
      // An API token carries every permission of the admin who created it. Inspect that admin's roles.
      try {
        const me = (await this.get<{ id?: string; profile?: { login?: string } }>("/api/v1/users/me", { retry: false })).body;
        res.principal = me.profile?.login ?? me.id ?? null;
        if (me.id) {
          const roles = (await this.get<Array<{ type?: string; label?: string }>>(`/api/v1/users/${encodeURIComponent(me.id)}/roles`, { retry: false })).body;
          for (const r of Array.isArray(roles) ? roles : []) {
            const t = r.type ?? "UNKNOWN";
            res.checks.push({ permission: `admin role: ${t}`, granted: true, required: false, excessive: OKTA_READ_ONLY_ROLES.includes(t) ? undefined : true });
          }
        }
      } catch (e) {
        const status = (e as ConnectorError).status;
        if (status === 401) { res.errors.push("API token rejected (expired, revoked or for another org)"); return res; }
        res.warnings.push(this.scrub(`could not inspect the token owner's admin roles: ${(e as Error).message.slice(0, 160)}`));
      }
      res.warnings.push("API tokens cannot be scoped and expire after 30 days unused. Prefer an OAuth service app with okta.logs.read.");
    }
    const excessive = res.checks.filter((c) => c.excessive && c.granted);
    if (excessive.length) {
      res.readOnly = false;
      res.warnings.push(`Credential is broader than needed: ${excessive.map((c) => c.permission).join(", ")}. Use a principal with only the Read-only Administrator role.`);
    }
    try {
      await this.get(this.logsQuery({ since: new Date(this.now() - 15 * 60_000).toISOString(), limit: 1 }), { retry: false });
      res.sampleReadOk = true;
      if (this.cfg.authMode === "api_token") res.checks.push({ permission: "System Log read", granted: true, required: true });
    } catch (e) {
      if (this.cfg.authMode === "api_token") res.checks.push({ permission: "System Log read", granted: false, required: true });
      res.errors.push(this.scrub(`System Log read failed: ${(e as Error).message}`));
    }
    res.ok = res.sampleReadOk && res.errors.length === 0;
    return res;
  }

  async discoverSources(): Promise<DiscoveredSource[]> {
    return Promise.all(oktaKnownSources().map(async (s) => {
      let available = false;
      let note: string | undefined;
      try { available = ((await this.get<unknown[]>(this.logsQuery({ since: new Date(this.now() - 24 * 3600_000).toISOString(), limit: 1, filter: s.filter }), { retry: false })).body ?? []).length > 0; }
      catch (e) { note = this.scrub((e as Error).message.slice(0, 160)); }
      return { ...s, available, meta: { ...s.meta, ...(note ? { error: note } : {}) } };
    }));
  }

  async listEvents(q: ListEventsQuery): Promise<EventPage> {
    if (q.sourceType !== OKTA_SOURCE) throw new Error(`source type ${q.sourceType} not implemented for Okta`);
    const { body, headers } = await this.get<unknown[]>(this.logsQuery({
      since: q.start.toISOString(), until: q.end.toISOString(), limit: Math.min(q.pageSize ?? 1000, 1000), filter: q.filter, after: q.pageToken,
    }));
    const raw = Array.isArray(body) ? body : [];
    return { raw, nextPageToken: raw.length ? this.nextCursor(headers.get("link")) : null };
  }

  /** `after` cursor from the Link rel="next" header; the link must stay on this org's /api/v1/logs. */
  private nextCursor(link: string | null): string | null {
    const next = link?.split(",").map((s) => s.trim()).find((s) => /;\s*rel="?next"?/.test(s));
    const url = next?.match(/^<([^>]+)>/)?.[1];
    if (!url) return null;
    return new URL(assertSameOriginLink(url, this.base, "/api/v1/logs")).searchParams.get("after");
  }

  normalize(raw: unknown, _sourceType: string): CanonicalEvent {
    return normalizeOkta(raw, this.accountRef);
  }

  async getCheckpoint(sourceId: string) { return this.checkpoints?.get(sourceId) ?? null; }
  async saveCheckpoint(sourceId: string, cp: { watermark: string | null; pageToken: string | null }) { await this.checkpoints?.save(sourceId, cp); }
  async disconnect() {}
}

// ---------- normalization ----------

type Obj = Record<string, any>;
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const isIp = (s: string | null) => !!s && (/^(\d{1,3}\.){3}\d{1,3}$/.test(s) || (/^[0-9a-f:]+$/i.test(s) && s.includes(":")));

const AUTH_EVENT = /^(user\.session\.start|user\.authentication\.|user\.mfa\.okta_verify\.deny_push)/;
const PRIVILEGE_GRANT = /^(user\.account\.privilege\.grant|group\.privilege\.grant)$/;
const PRIVILEGE_REVOKE = /^(user\.account\.privilege\.revoke|group\.privilege\.revoke)$/;
const CRED_CREATE = /^system\.api_token\.create$/;
const FACTOR_CHANGE = /^user\.mfa\.factor\.(deactivate|reset_all)$/;
const POLICY_CHANGE = /^(policy\.(lifecycle|rule)\.(update|deactivate|delete)|zone\.(update|delete|deactivate)|system\.(mfa|org\.rate_limit)\.)/;
const LOG_CHANGE = /^(system\.log_stream\.lifecycle\.(deactivate|delete|update)|event_hook\.(deactivated|deleted))$/;
const THREAT = /^(security\.threat\.detected|security\.breached_credential\.detected|user\.risk\.detect|security\.attack\.(start|end)|user\.account\.report_suspicious_activity_by_enduser)$/;
const SEV: Record<string, Severity> = { DEBUG: "info", INFO: "info", WARN: "medium", ERROR: "high" };

/** Normalize one Okta System Log LogEvent. Absent values are null; nothing is invented. */
export function normalizeOkta(raw: unknown, accountRef: string | null): CanonicalEvent {
  const e = (raw ?? {}) as Obj;
  const eventType = str(e.eventType) ?? "unknown";
  const ts = str(e.published);
  const d = ts ? new Date(ts) : null;
  if (!d || Number.isNaN(d.getTime())) throw new Error("Okta event without a valid published timestamp");
  const actor: Obj = e.actor ?? {};
  const client: Obj = e.client ?? {};
  const outcome: Obj = e.outcome ?? {};
  const result = (str(outcome.result) ?? "").toUpperCase();
  const debug: Obj = e.debugContext?.debugData ?? {};
  const targets: Obj[] = Array.isArray(e.target) ? e.target : [];
  const target = targets[0] ?? {};
  const geo: Obj = client.geographicalContext ?? {};
  const sec: Obj = e.securityContext ?? {};

  const success = result === "SUCCESS" || result === "ALLOW";
  const failure = result === "FAILURE" || result === "DENY";
  const deniedPush = eventType.startsWith("user.mfa.okta_verify.deny_push");
  const status = deniedPush ? "failure" : success ? "success" : result === "DENY" && eventType.startsWith("policy.") ? "blocked" : failure ? "failure" : result ? "unknown" : null;

  const cats: EventCategory[] = [];
  let type = `okta.${eventType}`;
  if (AUTH_EVENT.test(eventType)) {
    // a rejected Okta Verify push is logged as its own event type, without a FAILURE outcome
    if (deniedPush || failure) { cats.push("auth.failure"); type = "auth.failure"; }
    else if (success) { cats.push("auth.success"); type = "auth.success"; }
  }
  if (eventType === "policy.evaluate_sign_on" && result === "DENY") cats.push("policy.denied");
  if (PRIVILEGE_GRANT.test(eventType)) cats.push("iam.change", "iam.privilege_grant");
  if (PRIVILEGE_REVOKE.test(eventType) || FACTOR_CHANGE.test(eventType)) cats.push("iam.change");
  if (CRED_CREATE.test(eventType)) cats.push("iam.change", "iam.credential_create");
  if (POLICY_CHANGE.test(eventType)) cats.push("security_policy.change");
  if (LOG_CHANGE.test(eventType)) cats.push("logging.config_change");
  const threat = THREAT.test(eventType);
  if (threat) { cats.push("security.finding"); type = "security.finding"; }
  if (!cats.length && actor.type && actor.type !== "User" && actor.type !== "PublicClientApp") cats.push("cloud.api_call");

  const alt = str(actor.alternateId);
  const ip = str(client.ipAddress);
  const severity: Severity | null = threat ? "high" : SEV[(str(e.severity) ?? "").toUpperCase()] ?? null;
  return {
    cloudProvider: "okta",
    projectOrAccountReference: accountRef,
    region: null,
    sourceType: OKTA_SOURCE,
    sourceName: "okta_system_log",
    eventTimestamp: d.toISOString(),
    resourceType: str(target.type),
    resourceId: str(target.alternateId) ?? str(target.id),
    serviceName: "okta",
    severity,
    principal: alt && alt !== "unknown" ? alt : str(actor.id),
    sourceIp: isIp(ip) ? ip : null,
    destinationIp: null,
    action: eventType,
    status,
    httpStatus: null, httpMethod: null, urlPath: null,
    userAgent: str(client.userAgent?.rawUserAgent),
    traceId: str(e.transaction?.id),
    requestId: str(debug.requestId),
    normalizedEventType: type,
    categories: [...new Set(cats)],
    providerEventId: str(e.uuid),
    normalized: redactDeep({
      ocsf: AUTH_EVENT.test(eventType) ? { class_uid: 3002, class_name: "Authentication" } : threat ? { class_uid: 2004, class_name: "Detection Finding" } : { class_uid: 3004, class_name: "Entity Management" },
      okta: {
        event_type: eventType, display_message: str(e.displayMessage), outcome: result || null, reason: str(outcome.reason),
        actor: { id: str(actor.id), type: str(actor.type), display_name: str(actor.displayName) },
        targets: targets.slice(0, 10).map((t) => ({ id: str(t.id), type: str(t.type), alternate_id: str(t.alternateId), display_name: str(t.displayName) })),
        geo: { city: str(geo.city), state: str(geo.state), country: str(geo.country) },
        asn: typeof sec.asNumber === "number" ? sec.asNumber : null, as_org: str(sec.asOrg), isp: str(sec.isp), is_proxy: typeof sec.isProxy === "boolean" ? sec.isProxy : null,
        factor: str(debug.factor), threat_suspected: debug.threatSuspected === undefined ? null : String(debug.threatSuspected).toLowerCase() === "true",
        risk: str(debug.risk), behaviors: str(debug.behaviors), privilege_granted: str(debug.privilegeGranted),
        session_id: str(e.authenticationContext?.externalSessionId), credential_type: str(e.authenticationContext?.credentialType),
      },
    }),
  };
}

// ---------- registry definition ----------

const OktaConfigSchema = z.object({
  orgUrl: z.string().url().refine((u) => { try { oktaOrigin(u); return true; } catch { return false; } }, "must be https://<org>.okta.com (or oktapreview.com / okta-emea.com / okta-gov.com)")
    .meta({ title: "Okta org URL", description: "Your Okta-hosted org URL, not a custom domain", ui: { placeholder: "https://acme.okta.com", order: 0 } }),
  authMode: z.enum(["oauth_service_app", "api_token"]).default("oauth_service_app")
    .meta({ title: "Authentication", ui: { kind: "select", order: 1, labels: { oauth_service_app: "OAuth service app (recommended)", api_token: "API token (SSWS)" } } }),
  clientId: z.string().regex(/^[A-Za-z0-9]{10,64}$/, "Okta client IDs are alphanumeric").optional()
    .meta({ title: "Client ID", description: "API Services app granted the okta.logs.read scope", ui: { order: 2, showWhen: { authMode: ["oauth_service_app"] } } }),
  keyId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/).optional()
    .meta({ title: "Key ID (kid, optional)", description: "Needed only if the app has more than one public key", ui: { order: 3, showWhen: { authMode: ["oauth_service_app"] } } }),
});
type OktaConfig = z.infer<typeof OktaConfigSchema>;

const OktaCredentialSchema = z.object({
  privateKey: z.string().min(100).max(10_000).optional()
    .meta({ title: "Private key (PEM or JWK)", description: "The service app's private key. Stored encrypted; never returned.", ui: { kind: "textarea", showWhen: { authMode: ["oauth_service_app"] } } }),
  apiToken: z.string().regex(/^[A-Za-z0-9_-]{20,128}$/, "invalid Okta API token").optional()
    .meta({ title: "API token", description: "Created by a Read-only Administrator. Stored encrypted; never returned.", ui: { kind: "secret", showWhen: { authMode: ["api_token"] } } }),
});
type OktaCredentials = z.infer<typeof OktaCredentialSchema>;

export const oktaConnectorDefinition: ConnectorDefinition<OktaConfig, OktaCredentials> = {
  id: "okta", kind: "cloud", displayName: "Okta", version: "1.0.0",
  description: "Okta System Log: sign-ins, MFA, admin role grants, API tokens, policy changes and ThreatInsight detections.",
  configSchema: OktaConfigSchema,
  credentialSchema: OktaCredentialSchema,
  authModes: [
    { id: "oauth_service_app", label: "OAuth service app", description: "client_credentials with private_key_jwt, scope okta.logs.read only" },
    { id: "api_token", label: "API token (SSWS)", description: "Inherits the creating admin's rights; flagged as over-privileged unless that admin is read-only" },
  ],
  authModeOf: (c) => c.authMode,
  accountRefOf: (c) => new URL(oktaOrigin(c.orgUrl)).hostname,
  validate: (c, creds) => {
    if (c.authMode === "oauth_service_app") {
      if (!c.clientId) return "clientId is required for the OAuth service app";
      if (!creds?.privateKey) return "privateKey is required for the OAuth service app";
      try { loadKey(creds.privateKey); } catch (e) { return (e as Error).message; }
    } else if (!creds?.apiToken) return "apiToken is required for API token auth";
    return null;
  },
  prepareSecrets: (c, creds) => (!creds ? null : c.authMode === "api_token" ? { apiToken: creds.apiToken } : { privateKey: creds.privateKey }),
  create: (c, secrets, cps, rt) => new OktaConnector(c, secrets, cps, rt),
  knownSources: () => oktaKnownSources(),
  normalizers: { "*": (raw, ctx) => normalizeOkta(raw, new URL(oktaOrigin(ctx.config.orgUrl)).hostname) },
  onboardingInstructions: (c) => ({
    steps: c.authMode === "api_token"
      ? [
        "Sign in to the Okta Admin Console as an administrator who holds only the Read-only Administrator role (create a dedicated vigil-reader admin if needed).",
        "Security → API → Tokens → Create token → \"vigil-reader\". The token inherits that admin's rights and expires after 30 days unused.",
        "Prefer switching to an OAuth service app: it can be limited to the okta.logs.read scope.",
      ]
      : [
        "Applications → Create App Integration → API Services → name it \"vigil-reader\".",
        "General → Client Credentials → Edit → Public key / Private key → Add key → Generate new key. Copy the private key (PEM) into Vigil. Clear \"Require DPoP\" (not supported yet).",
        "Okta API Scopes → grant okta.logs.read only.",
        "Admin roles → Edit assignments → Read-only Administrator only.",
      ],
    api: oktaOrigin(c.orgUrl),
    note: "Vigil only calls GET /api/v1/logs (plus /oauth2/v1/token, or /api/v1/users/me and its roles in API-token mode). Okta keeps System Log events for 90 days and allows about 60 log requests a minute per org.",
  }),
  auditSourcePrefixes: [OKTA_SOURCE],
  formHelp: "Use an OAuth API Services app with only the okta.logs.read scope and the Read-only Administrator role. API tokens carry every right of the admin who created them.",
};
