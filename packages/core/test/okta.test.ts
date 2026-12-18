import { describe, it, expect } from "vitest";
import { generateKeyPairSync, randomUUID, verify, type KeyObject } from "node:crypto";
import {
  OktaConnector, oktaConnectorDefinition, normalizeOkta, oktaEvent, oktaOrigin, buildConnectorScenarios, normalizeScenario, runRules, SEED_RULES,
  describeConnector, RuleDefinitionSchema, deduplicationKey, type DetectableEvent,
} from "../src/index.js";

const ORG = "https://acme.okta.com";
const CLIENT_ID = "0oa1example2abc3def4";
const API_TOKEN = "00" + "x".repeat(36) + "T0K3N";
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const RSA_PEM = rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const EC_PEM = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
const decode = (part: string) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));

interface Fake {
  publicKey?: KeyObject;
  tokenScope?: string;
  tokenError?: { status: number; body: unknown; headers?: Record<string, string> };
  roles?: string[];
  meStatus?: number;
  onLogs?: (u: URL, n: number) => Response | undefined;
}
function fakeOkta(o: Fake = {}) {
  const calls: Array<{ method: string; url: URL; headers: Headers; body: string | null }> = [];
  let logCalls = 0;
  const f = (async (input: any, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    const body = init?.body ? String(init.body) : null;
    const method = init?.method ?? "GET";
    calls.push({ method, url, headers, body });
    expect(url.origin).toBe(ORG);
    if (url.pathname === "/oauth2/v1/token") {
      expect(method).toBe("POST");
      if (o.tokenError) return json(o.tokenError.body, o.tokenError.status, o.tokenError.headers);
      const p = new URLSearchParams(body!);
      expect(p.get("grant_type")).toBe("client_credentials");
      expect(p.get("scope")).toBe("okta.logs.read");
      const [h, c, s] = p.get("client_assertion")!.split(".");
      const header = decode(h!), claims = decode(c!);
      expect(claims).toMatchObject({ iss: CLIENT_ID, sub: CLIENT_ID, aud: `${ORG}/oauth2/v1/token` });
      expect(claims.exp - claims.iat).toBeLessThanOrEqual(300);
      if (o.publicKey) {
        const ok = verify("sha256", Buffer.from(`${h}.${c}`), header.alg === "ES256" ? { key: o.publicKey, dsaEncoding: "ieee-p1363" } : o.publicKey, Buffer.from(s!, "base64url"));
        expect(ok, "client assertion signature").toBe(true);
      }
      return json({ token_type: "Bearer", expires_in: 3600, access_token: "eyJ.access.token-abcdef", scope: o.tokenScope ?? "okta.logs.read" });
    }
    expect(method).toBe("GET"); // everything except the token endpoint is read-only
    if (url.pathname === "/api/v1/users/me") return o.meStatus ? json({ errorCode: "E0000011" }, o.meStatus) : json({ id: "00uadmin1", profile: { login: "vigil-reader@example.com" } });
    if (url.pathname === "/api/v1/users/00uadmin1/roles") return json((o.roles ?? ["READ_ONLY_ADMIN"]).map((type) => ({ type })));
    if (url.pathname === "/api/v1/logs") {
      const custom = o.onLogs?.(url, logCalls++);
      if (custom) return custom;
      return json([]);
    }
    return json({ errorCode: "E0000007" }, 404);
  }) as typeof fetch;
  return { f, calls };
}

const oauthCfg = oktaConnectorDefinition.configSchema.parse({ orgUrl: ORG, authMode: "oauth_service_app", clientId: CLIENT_ID });
const tokenCfg = oktaConnectorDefinition.configSchema.parse({ orgUrl: ORG, authMode: "api_token" });
const oauth = (f: typeof fetch, key = RSA_PEM, sleeps: number[] = []) => new OktaConnector(oauthCfg, { privateKey: key }, undefined, { fetch: f }, { sleep: async (ms) => { sleeps.push(ms); } });
const ssws = (f: typeof fetch) => new OktaConnector(tokenCfg, { apiToken: API_TOKEN }, undefined, { fetch: f }, { sleep: async () => {} });

describe("Okta org URL", () => {
  it("accepts Okta-operated hosts only", () => {
    expect(oktaOrigin("https://acme.okta.com/")).toBe("https://acme.okta.com");
    expect(oktaOrigin("https://Acme-Dev.oktapreview.com")).toBe("https://acme-dev.oktapreview.com");
    expect(oktaOrigin("https://acme.okta-emea.com")).toBe("https://acme.okta-emea.com");
    for (const bad of ["http://acme.okta.com", "https://okta.com.evil.example", "https://evil.example", "https://acme.okta.com:8443", "https://user:pw@acme.okta.com", "https://169.254.169.254", "not a url"]) {
      expect(() => oktaOrigin(bad), bad).toThrow();
    }
    expect(oktaConnectorDefinition.configSchema.safeParse({ orgUrl: "https://login.example.com", authMode: "api_token" }).success).toBe(false);
  });
});

describe("Okta permission probe", () => {
  it("OAuth service app with okta.logs.read only → OK, read-only, signed RS256 assertion", async () => {
    const { f, calls } = fakeOkta({ publicKey: rsa.publicKey });
    const r = await oauth(f).testConnection();
    expect(r).toMatchObject({ ok: true, readOnly: true, provider: "okta", accountRef: "acme.okta.com", sampleReadOk: true, principal: `service app ${CLIENT_ID}` });
    expect(r.checks).toEqual([{ permission: "okta.logs.read", granted: true, required: true }]);
    const logs = calls.find((c) => c.url.pathname === "/api/v1/logs")!;
    expect(logs.headers.get("authorization")).toBe("Bearer eyJ.access.token-abcdef");
  });
  it("EC P-256 keys sign ES256 assertions", async () => {
    const r = await oauth(fakeOkta({ publicKey: ec.publicKey }).f, EC_PEM).testConnection();
    expect(r.ok).toBe(true);
  });
  it("extra granted scopes are flagged as over-privileged", async () => {
    const r = await oauth(fakeOkta({ tokenScope: "okta.logs.read okta.users.manage" }).f).testConnection();
    expect(r.readOnly).toBe(false);
    expect(r.checks.filter((c) => c.excessive).map((c) => c.permission)).toEqual(["okta.users.manage"]);
  });
  it("DPoP-bound service app → clear, actionable error", async () => {
    const r = await oauth(fakeOkta({ tokenError: { status: 400, body: { error: "invalid_dpop_proof", error_description: "DPoP proof required" } } }).f).testConnection();
    expect(r.ok).toBe(false);
    expect(r.errors[0]).toMatch(/requires DPoP/);
  });
  it("API token owned by a Super Admin → over-privileged", async () => {
    const r = await ssws(fakeOkta({ roles: ["SUPER_ADMIN"] }).f).testConnection();
    expect(r).toMatchObject({ ok: true, readOnly: false, principal: "vigil-reader@example.com" });
    expect(r.checks.find((c) => c.excessive)!.permission).toBe("admin role: SUPER_ADMIN");
  });
  it("API token owned by a Read-only Admin → read-only, still advised to use OAuth", async () => {
    const { f, calls } = fakeOkta({ roles: ["READ_ONLY_ADMIN"] });
    const r = await ssws(f).testConnection();
    expect(r).toMatchObject({ ok: true, readOnly: true });
    expect(r.warnings.join(" ")).toMatch(/OAuth service app/);
    expect(calls[0]!.headers.get("authorization")).toBe(`SSWS ${API_TOKEN}`);
  });
  it("rejected API token → error, token never echoed", async () => {
    const r = await ssws(fakeOkta({ meStatus: 401 }).f).testConnection();
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r)).not.toContain(API_TOKEN);
  });
});

describe("Okta System Log paging", () => {
  const start = new Date("2026-12-01T00:00:00Z"), end = new Date("2026-12-01T01:00:00Z");
  it("follows the Link rel=next cursor and sends since/until/after", async () => {
    const ev = oktaEvent({ ts: new Date("2026-12-01T00:10:00Z"), eventType: "user.session.start", actor: "jane@example.com", ip: "203.0.113.5" });
    const { f, calls } = fakeOkta({
      onLogs: (u, n) => n === 0
        ? json([ev], 200, { link: `<${ORG}/api/v1/logs?limit=1000>; rel="self", <${ORG}/api/v1/logs?since=x&after=1733011800000_1>; rel="next"` })
        : json([]),
    });
    const c = ssws(f);
    const p1 = await c.listEvents({ sourceType: "okta_system_log", filter: 'eventType sw "user."', start, end });
    expect(p1).toMatchObject({ raw: [ev], nextPageToken: "1733011800000_1" });
    const q = calls.find((x) => x.url.pathname === "/api/v1/logs")!.url.searchParams;
    expect(Object.fromEntries(q)).toMatchObject({ since: start.toISOString(), until: end.toISOString(), sortOrder: "ASCENDING", limit: "1000", filter: 'eventType sw "user."' });
    const p2 = await c.listEvents({ sourceType: "okta_system_log", filter: null, start, end, pageToken: p1.nextPageToken });
    expect(calls.filter((x) => x.url.pathname === "/api/v1/logs")[1]!.url.searchParams.get("after")).toBe("1733011800000_1");
    expect(p2.nextPageToken).toBeNull(); // empty page ends paging
  });
  it("refuses a next link that leaves the org", async () => {
    const ev = oktaEvent({ ts: start, eventType: "user.session.start", actor: "a@example.com" });
    const { f } = fakeOkta({ onLogs: () => json([ev], 200, { link: `<https://evil.example/api/v1/logs?after=1>; rel="next"` }) });
    await expect(ssws(f).listEvents({ sourceType: "okta_system_log", filter: null, start, end })).rejects.toThrow(/refusing to follow/);
  });
  it("waits for X-Rate-Limit-Reset on 429, then retries", async () => {
    const sleeps: number[] = [];
    const reset = String(Math.floor(Date.now() / 1000) + 7);
    const { f } = fakeOkta({ onLogs: (_u, n) => (n === 0 ? json({ errorCode: "E0000047" }, 429, { "x-rate-limit-remaining": "0", "x-rate-limit-reset": reset }) : json([])) });
    const r = await oauth(f, RSA_PEM, sleeps).listEvents({ sourceType: "okta_system_log", filter: null, start, end });
    expect(r.raw).toEqual([]);
    expect(sleeps.some((ms) => ms >= 5000 && ms <= 8000)).toBe(true);
  });
});

describe("Okta normalization", () => {
  it("maps a sign-in failure", () => {
    const raw = oktaEvent({ ts: new Date("2026-12-01T00:00:00Z"), eventType: "user.session.start", actor: "jane@example.com", ip: "203.0.113.5", result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN" });
    const e = normalizeOkta(raw, "acme.okta.com");
    expect(e).toMatchObject({
      cloudProvider: "okta", projectOrAccountReference: "acme.okta.com", sourceType: "okta_system_log", principal: "jane@example.com", sourceIp: "203.0.113.5",
      action: "user.session.start", status: "failure", categories: ["auth.failure"], normalizedEventType: "auth.failure", severity: "medium", providerEventId: raw.uuid,
      userAgent: "Mozilla/5.0 (synthetic)",
    });
    expect(e.normalized.okta).toMatchObject({ outcome: "FAILURE", reason: "INVALID_CREDENTIALS", geo: { country: "United States" } });
    expect(deduplicationKey(e, "{}")).toBe(deduplicationKey(normalizeOkta(raw, "acme.okta.com"), "{}"));
  });
  it("classifies rejected pushes, admin grants, tokens, policy and log-stream changes, threats", () => {
    const n = (eventType: string, extra: Partial<Parameters<typeof oktaEvent>[0]> = {}) => normalizeOkta(oktaEvent({ ts: new Date(), eventType, actor: "a@example.com", ...extra }), "acme.okta.com");
    expect(n("user.mfa.okta_verify.deny_push")).toMatchObject({ status: "failure", categories: ["auth.failure"] });
    expect(n("user.account.privilege.grant", { debug: { privilegeGranted: "Super administrator" } })).toMatchObject({ categories: ["iam.change", "iam.privilege_grant"], normalized: { okta: { privilege_granted: "Super administrator" } } });
    expect(n("system.api_token.create").categories).toEqual(["iam.change", "iam.credential_create"]);
    expect(n("policy.rule.deactivate").categories).toEqual(["security_policy.change"]);
    expect(n("system.log_stream.lifecycle.deactivate").categories).toEqual(["logging.config_change"]);
    expect(n("security.threat.detected", { result: "DENY" })).toMatchObject({ categories: ["security.finding"], severity: "high", normalizedEventType: "security.finding" });
    expect(n("policy.evaluate_sign_on", { result: "DENY" })).toMatchObject({ status: "blocked", categories: ["policy.denied"] });
    expect(n("user.session.start", { actor: "unknown" }).principal).toMatch(/^00u/); // falls back to actor id
    expect(n("user.session.start", { ip: "not-an-ip" }).sourceIp).toBeNull();
  });
  it("rejects events without a timestamp", () => {
    expect(() => normalizeOkta({ eventType: "user.session.start" }, null)).toThrow(/timestamp/);
  });
});

describe("Okta detections + registry", () => {
  for (const s of buildConnectorScenarios().filter((x) => x.connector === "okta")) {
    it(`scenario ${s.id} fires ${s.expectedRules.join(", ")}`, () => {
      const evs: DetectableEvent[] = normalizeScenario(s).map((e) => ({ ...e, id: randomUUID() }));
      const fired = new Set(runRules(SEED_RULES, evs).map((h) => h.ruleId));
      for (const r of s.expectedRules) expect(fired, `${r} should fire`).toContain(r);
    });
  }
  it("MFA push accepted without prior rejections does not fire the fatigue rules", () => {
    const evs: DetectableEvent[] = [normalizeOkta(oktaEvent({ ts: new Date(), eventType: "user.authentication.auth_via_mfa", actor: "a@example.com" }), "acme.okta.com")].map((e) => ({ ...e, id: randomUUID() }));
    const fired = runRules(SEED_RULES, evs).map((h) => h.ruleId);
    expect(fired).not.toContain("VGL-OKTA-001");
    expect(fired).not.toContain("VGL-OKTA-002");
  });
  it("seed rules for okta parse and target the okta connector", () => {
    const okta = SEED_RULES.filter((r) => r.ruleId.startsWith("VGL-OKTA-"));
    expect(okta).toHaveLength(6);
    for (const r of okta) expect(RuleDefinitionSchema.parse(r).provider).toBe("okta");
  });
  it("describes credentials as secret fields shown per auth mode", () => {
    const d = describeConnector(oktaConnectorDefinition, { production: true });
    expect(d.fields.filter((f) => f.secret).map((f) => [f.name, f.showWhen])).toEqual([["privateKey", { authMode: ["oauth_service_app"] }], ["apiToken", { authMode: ["api_token"] }]]);
    expect(JSON.stringify(d)).not.toContain("PRIVATE KEY");
  });
  it("validates credentials per auth mode", () => {
    const v = oktaConnectorDefinition.validate!;
    const rt = { production: true, env: {} };
    expect(v(oauthCfg, { privateKey: RSA_PEM }, rt)).toBeNull();
    expect(v(oauthCfg, { privateKey: "-----BEGIN PRIVATE KEY-----\n" + "A".repeat(120) + "\n-----END PRIVATE KEY-----" }, rt)).toMatch(/not a valid/);
    expect(v(oauthCfg, undefined, rt)).toMatch(/privateKey/);
    expect(v(tokenCfg, { apiToken: API_TOKEN }, rt)).toBeNull();
    expect(v(tokenCfg, {}, rt)).toMatch(/apiToken/);
    expect(oktaConnectorDefinition.prepareSecrets(tokenCfg, { apiToken: API_TOKEN, privateKey: RSA_PEM })).toEqual({ apiToken: API_TOKEN });
    expect(oktaConnectorDefinition.accountRefOf(oauthCfg)).toBe("acme.okta.com");
  });
});
