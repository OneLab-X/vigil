import { describe, it, expect } from "vitest";
import {
  buildBehaviorScenarios, buildScenarios, normalizeGcpEntry, normalizeCloudTrail, BEHAVIOR_SEED_RULES, SEED_RULES, RuleDefinitionSchema,
  runRules, runRule, computeFeatures, enumerationScore, adaptiveRetries, parallelActors, baselineFrom, robustZ, behaviorScope, getField,
  MIN_BASELINE_SAMPLES, type DetectableEvent, type RuleDefinition, type BehaviorObservation, type Baseline,
} from "../src/index.js";

let n = 0;
const id = () => `00000000-0000-4000-9000-${(++n).toString(16).padStart(12, "0")}`;
function ev(o: Partial<DetectableEvent> & { t: number }): DetectableEvent {
  const { t, ...rest } = o;
  return {
    id: id(), cloudProvider: "gcp", projectOrAccountReference: "p", region: null, sourceType: "gcp_gae_app", sourceName: null,
    eventTimestamp: new Date(t).toISOString(), resourceType: null, resourceId: null, serviceName: null, severity: null, principal: null,
    sourceIp: "203.0.113.1", destinationIp: null, action: null, status: "success", httpStatus: 200, httpMethod: "GET", urlPath: "/",
    userAgent: "python-requests/2.31.0", traceId: null, requestId: null, normalizedEventType: "http.request", categories: ["http.request"],
    normalized: {}, ...rest,
  };
}
const T = Date.UTC(2026, 10, 30, 10);
const enabled = (rs: RuleDefinition[]) => rs.map((r) => RuleDefinitionSchema.parse({ ...r, enabled: true }));
const rule = (q: unknown, extra: Partial<RuleDefinition> = {}) => RuleDefinitionSchema.parse({ ruleId: "TEST-BHV", name: "test", description: "test rule", severity: "low", detectionQuery: q, ...extra });

describe("features", () => {
  it("interarrival CV: machine-regular ≈ 0, human jitter high, too few gaps null", () => {
    const regular = Array.from({ length: 20 }, (_, i) => ev({ t: T + i * 2000 }));
    let ts = T; const jitter = [1, 40, 3, 25, 2, 60, 5, 30, 1, 45, 8].map((g) => ev({ t: (ts += g * 1000) }));
    expect(computeFeatures(regular, ["interarrival_cv"], { windowStart: T }).interarrival_cv).toBe(0);
    expect(computeFeatures(jitter, ["interarrival_cv"], { windowStart: T }).interarrival_cv!).toBeGreaterThan(0.8);
    expect(computeFeatures(regular.slice(0, 5), ["interarrival_cv"], { windowStart: T }).interarrival_cv).toBeNull();
  });
  it("request rate and median gap", () => {
    const f = computeFeatures(Array.from({ length: 31 }, (_, i) => ev({ t: T + i * 2000 })), ["request_rate_per_min", "median_gap_seconds", "event_count"], { windowStart: T });
    expect(f).toEqual({ request_rate_per_min: 31, median_gap_seconds: 2, event_count: 31 });
  });
  it("enumeration: sequential ids high, random own-ids low, too few ids 0", () => {
    expect(enumerationScore(Array.from({ length: 10 }, (_, i) => ev({ t: T + i, urlPath: `/api/users/${500 + i}` })))).toBe(1);
    expect(enumerationScore([9187, 1204, 5533, 77, 30411, 9902].map((x, i) => ev({ t: T + i, urlPath: `/orders/${x}` })))).toBe(0);
    expect(enumerationScore([1, 2, 3].map((x, i) => ev({ t: T + i, urlPath: `/a/${x}` })))).toBe(0);
    expect(enumerationScore(Array.from({ length: 10 }, (_, i) => ev({ t: T + i, urlPath: `/u/${i * 2}/posts` })))).toBe(1);
  });
  it("adaptive retries: mutated follow-up counts, identical retry does not", () => {
    const mutated = [ev({ t: T, urlPath: "/admin", httpStatus: 403 }), ev({ t: T + 1000, urlPath: "/admin", httpMethod: "POST", httpStatus: 403 }), ev({ t: T + 2000, urlPath: "/admin", httpStatus: 200, normalized: { http: { query: "x=1" } } })];
    expect(adaptiveRetries(mutated)).toEqual({ denials: 2, adaptive: 2 });
    const blind = [0, 1, 2, 3].map((i) => ev({ t: T + i * 1000, urlPath: "/api", httpStatus: 429 }));
    expect(adaptiveRetries(blind)).toEqual({ denials: 4, adaptive: 0 });
    const late = [ev({ t: T, urlPath: "/admin", httpStatus: 403 }), ev({ t: T + 31_000, urlPath: "/admin", httpMethod: "POST", httpStatus: 403 })];
    expect(adaptiveRetries(late).adaptive).toBe(0);
  });
  it("error_then_success, ratios, breadth", () => {
    const s = [ev({ t: T, urlPath: "/a/1", httpStatus: 403 }), ev({ t: T + 1, urlPath: "/a/2", httpStatus: 200 }), ev({ t: T + 2, urlPath: "/b", httpStatus: 404 }), ev({ t: T + 3, urlPath: "/c", httpStatus: 404, httpMethod: "POST" })];
    expect(computeFeatures(s, ["error_then_success", "not_found_ratio", "not_found_breadth", "forbidden_ratio", "error_ratio", "path_breadth", "method_diversity"], { windowStart: T }))
      .toEqual({ error_then_success: 1, not_found_ratio: 0.5, not_found_breadth: 2, forbidden_ratio: 0.25, error_ratio: 0.75, path_breadth: 3, method_diversity: 2 });
  });
  it("novel_path_ratio needs context; templates first seen inside the window are novel", () => {
    const s = [ev({ t: T, urlPath: "/old/1" }), ev({ t: T + 1, urlPath: "/new/1" })];
    expect(computeFeatures(s, ["novel_path_ratio"], { windowStart: T }).novel_path_ratio).toBeNull();
    const seen = new Map([["/old/{int}", T - 86_400_000], ["/new/{int}", T]]);
    expect(computeFeatures(s, ["novel_path_ratio"], { windowStart: T, templateFirstSeen: (t) => seen.get(t) }).novel_path_ratio).toBe(0.5);
  });
  it("cloud features", () => {
    const api = (action: string, denied = false) => ev({ t: T, httpStatus: null, httpMethod: null, urlPath: null, action, status: denied ? "blocked" : "success", categories: denied ? ["cloud.api_call", "policy.denied"] : ["cloud.api_call"] });
    const s = [api("GetSecretValue"), api("ListSecrets", true), api("ListRoles"), api("GetPolicyVersion"), api("DescribeInstances", true)];
    expect(computeFeatures(s, ["api_breadth", "denied_api_breadth", "permission_probe_ratio", "credential_discovery_count", "privilege_exploration_count"], { windowStart: T }))
      .toEqual({ api_breadth: 5, denied_api_breadth: 2, permission_probe_ratio: 0.4, credential_discovery_count: 2, privilege_exploration_count: 2 });
  });
  it("credential paths over HTTP count as discovery", () => {
    const s = ["/latest/meta-data/iam/security-credentials/", "/.env", "/.git/config", "/index.html"].map((p, i) => ev({ t: T + i, urlPath: p }));
    expect(computeFeatures(s, ["credential_discovery_count"], { windowStart: T }).credential_discovery_count).toBe(3);
  });
  it("parallel_actors: overlapping target sets count, small sets 0, cap → null", () => {
    const sets = new Map([["a", new Set(["/x", "/y", "/z"])], ["b", new Set(["/x", "/y", "/z", "/w"])], ["c", new Set(["/p", "/q", "/r"])], ["d", new Set(["/x"])]]);
    expect(Object.fromEntries(parallelActors(sets))).toEqual({ a: 1, b: 1, c: 0, d: 0 });
    expect(parallelActors(sets, 1).get("b")).toBeNull();
  });
});

describe("derived fields", () => {
  it("are readable by rules", () => {
    const e = ev({ t: T, urlPath: "/api/users/7", sourceIp: "203.0.113.9", normalized: { credential: { kind: "aws_access_key", id_hash: "ab".repeat(16), hint: "WXYZ" } } });
    expect(getField(e, "derived.pathTemplate")).toBe("/api/users/{int}");
    expect(getField(e, "derived.uaClass")).toBe("script");
    expect(getField(e, "derived.netblock")).toBe("203.0.113.0/24");
    expect(getField(e, "derived.credential")).toBe(`aws_access_key:${"ab".repeat(16)}`);
    expect(getField(ev({ t: T, sourceIp: "10.0.0.1" }), "derived.netblock")).toBeNull();
  });
  it("DSL accepts derived.* and rejects unknown derived names", () => {
    expect(() => rule({ kind: "match", where: { field: "derived.uaClass", op: "eq", value: "headless" } })).not.toThrow();
    expect(() => rule({ kind: "match", where: { field: "derived.nope", op: "eq", value: 1 } })).toThrow();
  });
});

describe("behavior DSL", () => {
  it("validates feature names, minMatched and window cap", () => {
    expect(() => rule({ kind: "behavior", actor: "sourceIp", windowMinutes: 15, features: [{ name: "nope", op: "gte", value: 1 }] })).toThrow();
    expect(() => rule({ kind: "behavior", actor: "sourceIp", windowMinutes: 15, minMatched: 2, features: [{ name: "event_count", op: "gte", value: 1 }] })).toThrow();
    expect(() => rule({ kind: "behavior", actor: "sourceIp", windowMinutes: 2000, features: [{ name: "event_count", op: "gte", value: 1 }] })).toThrow();
    expect(rule({ kind: "behavior", actor: "derived.uaFp", windowMinutes: 60, features: [{ name: "event_count", op: "gte", value: 1 }] }).detectionQuery).toMatchObject({ minEvents: 10 });
  });
  it("all seed rules parse; behaviour seeds ship disabled", () => {
    for (const r of SEED_RULES) expect(() => RuleDefinitionSchema.parse(r)).not.toThrow();
    expect(BEHAVIOR_SEED_RULES).toHaveLength(7);
    expect(BEHAVIOR_SEED_RULES.every((r) => !r.enabled && r.detectionQuery.kind === "behavior" && r.mitre.length > 0)).toBe(true);
  });
});

describe("behavior engine", () => {
  const evs = Array.from({ length: 30 }, (_, i) => ev({ t: T + i * 1000, urlPath: `/api/users/${i}` }));
  const q = { kind: "behavior", actor: "sourceIp", windowMinutes: 15, minEvents: 10, features: [{ name: "enumeration_score", op: "gte", value: 0.9, required: true }, { name: "interarrival_cv", op: "lte", value: 0.1 }] };

  it("fires with explainable details", () => {
    const [h, ...rest] = runRule(rule(q), evs);
    expect(rest).toHaveLength(0);
    expect(h!.groupKey).toEqual({ sourceIp: "203.0.113.1" });
    expect(h!.eventCount).toBe(30);
    expect(h!.details).toMatchObject({ kind: "behavior", matched: 2, min_matched: 2, features: { enumeration_score: 1, interarrival_cv: 0 }, events_in_window: 30 });
    expect((h!.details as any).conditions[0]).toMatchObject({ name: "enumeration_score", observed: 1, matched: true, required: true });
  });
  it("respects minEvents and required", () => {
    expect(runRule(rule({ ...q, minEvents: 31 }), evs)).toEqual([]);
    const notEnum = evs.map((e, i) => ({ ...e, urlPath: `/x/${i * 997}` }));
    expect(runRule(rule({ ...q, minMatched: 1 }), notEnum)).toEqual([]); // cv matches but required enumeration does not
  });
  it("windows are epoch-aligned: dedup keys stable across overlapping re-runs; split across windows", () => {
    const a = runRule(rule(q), evs), b = runRule(rule(q), [...evs].reverse());
    expect(a.map((h) => h.dedupKey)).toEqual(b.map((h) => h.dedupKey));
    expect(a[0]!.details).toEqual(b[0]!.details);
    const two = [...evs, ...evs.map((e) => ({ ...e, id: id(), eventTimestamp: new Date(Date.parse(e.eventTimestamp) + 15 * 60_000).toISOString() }))];
    expect(new Set(runRule(rule(q), two).map((h) => h.dedupKey)).size).toBe(2);
  });
  it("derived actor groups rotating IPs by user-agent fingerprint", () => {
    const rot = evs.map((e, i) => ({ ...e, sourceIp: `203.0.113.${(i % 10) + 1}` }));
    expect(runRule(rule(q), rot)).toEqual([]); // 3 events per IP < minEvents
    const hits = runRule(rule({ ...q, actor: "derived.uaFp" }), rot);
    expect(hits).toHaveLength(1);
    expect(Object.keys(hits[0]!.groupKey)).toEqual(["derived.uaFp"]);
  });
  it("emits observations for baselines", () => {
    const obs: BehaviorObservation[] = [];
    runRule(rule(q), evs, { observations: obs });
    expect(obs.map((o) => o.feature).sort()).toEqual(["enumeration_score", "interarrival_cv"]);
    expect(obs[0]).toMatchObject({ scope: behaviorScope({ actor: "sourceIp", windowMinutes: 15, where: undefined }), actor: "203.0.113.1", windowStart: Math.floor(T / 900_000) * 900_000 });
  });
  it("z_gte: cold → fallback; warm → robust z; no fallback → no match", () => {
    const zq = { kind: "behavior", actor: "sourceIp", windowMinutes: 15, minEvents: 10, features: [{ name: "path_breadth", op: "z_gte", value: 3, fallback: 25 }] };
    const wide = evs.map((e, i) => ({ ...e, urlPath: `/p${i}` })); // path_breadth 30
    expect(runRule(rule(zq), wide)).toHaveLength(1);
    expect((runRule(rule(zq), wide)[0]!.details as any).conditions[0]).toMatchObject({ used: "fallback", matched: true });
    const warm: Baseline = { median: 28, mad: 2, samples: MIN_BASELINE_SAMPLES };
    const ctx = { baselines: () => warm };
    expect(runRule(rule(zq), wide, ctx)).toEqual([]); // z ≈ 0.67 below 3
    const narrow: Baseline = { median: 3, mad: 1, samples: 500 };
    const h = runRule(rule(zq), wide, { baselines: () => narrow });
    expect((h[0]!.details as any).conditions[0]).toMatchObject({ used: "z", matched: true, baseline: { state: "ok", median: 3 } });
    expect(runRule(rule({ ...zq, features: [{ name: "path_breadth", op: "z_gte", value: 3 }] }), wide)).toEqual([]);
  });
  it("parallel_actors through the engine", () => {
    const group = (ip: string, off: number) => ["/a", "/b", "/c", "/d"].flatMap((p) => [0, 1, 2].map((k) => ev({ t: T + off + k * 100, sourceIp: ip, urlPath: p })));
    const all = [...group("203.0.113.1", 0), ...group("203.0.113.2", 50), ...group("203.0.113.3", 70)];
    const hits = runRule(rule({ kind: "behavior", actor: "sourceIp", windowMinutes: 15, minEvents: 10, features: [{ name: "parallel_actors", op: "gte", value: 2 }] }), all);
    expect(hits).toHaveLength(3);
  });
});

describe("labelled behaviour scenarios", () => {
  const rules = enabled(BEHAVIOR_SEED_RULES);
  for (const s of buildBehaviorScenarios()) {
    it(`${s.benign ? "trap" : "attack"}: ${s.id}`, () => {
      const fired = [...new Set(runRules(rules, s.events).map((h) => h.ruleId))].sort();
      expect(fired).toEqual(s.expectedRules);
    });
  }
  it("replay is deterministic", () => {
    const evs = buildBehaviorScenarios().flatMap((s) => s.events);
    expect(JSON.stringify(runRules(rules, evs))).toBe(JSON.stringify(runRules(rules, [...evs].reverse())));
  });
  it("existing detection scenarios: behaviour rules add no findings where none are expected", () => {
    const evs = buildScenarios(new Date(Date.UTC(2026, 10, 30, 12))).flatMap((s) => [
      ...(s.gcp ?? []).map((g) => normalizeGcpEntry(g, { projectId: "example-project", sourceType: "gcp_gae_app" })),
      ...(s.aws ?? []).map((r) => normalizeCloudTrail(r)),
    ]).map((c) => ({ ...c, id: id() }));
    const hits = runRules(rules, evs);
    // the original fixtures contain scanner/brute-force bursts; any behaviour hit must be on one of those actors
    for (const h of hits) expect(["VGL-BHV-001", "VGL-BHV-002", "VGL-BHV-003"]).toContain(h.ruleId);
  });
});

describe("baseline math", () => {
  it("median / MAD / robust z", () => {
    expect(baselineFrom([1, 2, 3, 4, 100])).toEqual({ median: 3, mad: 1, samples: 5 });
    expect(baselineFrom([])).toBeNull();
    expect(robustZ(10, { median: 3, mad: 1, samples: 100 })).toBeCloseTo(4.721, 2);
    expect(Number.isFinite(robustZ(10, { median: 0, mad: 0, samples: 100 }))).toBe(true);
  });
});
