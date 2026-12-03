import { describe, it, expect } from "vitest";
import {
  assignFinding, clusterFindings, scoreLink, newAgg, qualifies, CorrelationConfigSchema, DEFAULT_CORRELATION_CONFIG as CFG,
  type FindingNode, type EntityObs,
} from "../src/index.js";

const H = 3_600_000;
const T = Date.UTC(2026, 10, 30, 10);
const e = (type: EntityObs["type"], value: string, prevalence: number | null = null, extra: Partial<EntityObs> = {}): EntityObs => ({ type, value, prevalence, ...extra });
const TARGETS = ["/api/users/{int}", "/api/orders/{int}", "/api/admin/{int}", "/api/keys/{int}", "/api/export"];
function node(id: string, o: Partial<FindingNode> & { ents?: EntityObs[] } = {}): FindingNode {
  return { id, ruleId: "VGL-BHV-001", firstSeen: T, lastSeen: T + 600_000, entities: o.ents ?? [], targets: TARGETS, timing: { cv: 0.05, rate: 30 }, accounts: ["gcp:example-project"], ...o };
}
const agent = (i: number, prev: { ua?: number | null; nb?: number | null; ip?: number | null } = {}) => node(`f${i}`, {
  firstSeen: T + i * 60_000, lastSeen: T + i * 60_000 + 300_000,
  ents: [e("ip", `203.0.113.${10 + i}`, prev.ip ?? null, { ipClass: "public" }), e("netblock", "203.0.113.0/24", prev.nb ?? null), e("user_agent_fp", "aaaabbbbccccdddd", prev.ua ?? null, { uaClass: "script" })],
});
const sizes = (r: ReturnType<typeof clusterFindings>) => [...r.campaigns.values()].map((c) => c.findingCount).sort((a, b) => b - a);

describe("campaign correlation", () => {
  it("8 rotating IPs with one fingerprint and one target list → 1 campaign (cold tenant)", () => {
    const r = clusterFindings(Array.from({ length: 8 }, (_, i) => agent(i)), CFG);
    expect(sizes(r)).toEqual([8]);
    const d = r.decisions.get("f3")!;
    expect(d.action).toBe("attach");
    if (d.action === "attach") {
      expect(d.link.strong).toBe(false);
      expect(d.link.weakKinds).toBeGreaterThanOrEqual(2);
      expect(d.link.reasons.map((x) => x.kind)).toEqual(expect.arrayContaining(["shared_entity", "target_overlap", "timing"]));
    }
  });

  it("same, warm tenant with a rare fingerprint → still 1 campaign", () => {
    expect(sizes(clusterFindings(Array.from({ length: 8 }, (_, i) => agent(i, { ua: 0.01, nb: 0.03, ip: 0.001 })), CFG))).toEqual([8]);
  });

  it("legacy behaviour kept: the same IP (not shared) is a strong link", () => {
    const a = node("a", { ents: [e("ip", "198.51.100.9", null, { ipClass: "public" })], targets: [], timing: null, ruleId: "VGL-AUTH-001" });
    const b = node("b", { ents: [e("ip", "198.51.100.9", null, { ipClass: "public" })], targets: [], timing: null, ruleId: "VGL-HTTP-002", firstSeen: T + H });
    expect(sizes(clusterFindings([a, b], CFG))).toEqual([2]);
  });

  it("NAT trap: two users behind one busy corporate IP with a common browser stay separate", () => {
    const user = (id: string, p: string) => node(id, { ruleId: "VGL-IAM-001", timing: null, ents: [
      e("ip", "198.51.100.200", 0.6, { ipClass: "public" }), e("netblock", "198.51.100.0/24", 0.65), e("principal", p, 0.01),
      e("user_agent_fp", "chrome120", 0.55, { uaClass: "browser" }) ] });
    expect(sizes(clusterFindings([user("u1", "alice@example.com"), user("u2", "bob@example.com")], CFG))).toEqual([1, 1]);
  });

  it("CI runner pool marked shared infrastructure does not merge", () => {
    const ci = (i: number) => node(`ci${i}`, { ents: [e("ip", `192.0.2.${i}`, null, { ipClass: "public" }), e("netblock", "192.0.2.0/24", null), e("user_agent_fp", "terraform17", null, { uaClass: "cli" })] });
    const blocked = new Set(["netblock:192.0.2.0/24", "user_agent_fp:terraform17"]);
    expect(sizes(clusterFindings([ci(1), ci(2), ci(3)], CFG, blocked))).toEqual([1, 1, 1]);
    expect(sizes(clusterFindings([ci(1), ci(2), ci(3)], CFG))).toEqual([3]); // without the knowledge they would merge
  });

  it("one kind of weak evidence never merges, however strong", () => {
    const big = CorrelationConfigSchema.parse({ weights: { ...CFG.weights, user_agent_fp: 5 } });
    const a = node("a", { ents: [e("user_agent_fp", "x", 0.0)], targets: [], timing: null });
    const b = node("b", { ents: [e("user_agent_fp", "x", 0.0)], targets: [], timing: null });
    const l = scoreLink(b, newAgg("A", a), big);
    expect(l.score).toBeGreaterThan(1);
    expect(qualifies(l, big.mergeThreshold)).toBe(false);
  });

  it("bridge guard: a value shared by three campaigns does not chain them", () => {
    const camp = (id: string, ip: string) => node(id, { targets: [`/${id}/a`, `/${id}/b`, `/${id}/c`], timing: null, ents: [e("ip", ip, 0.001, { ipClass: "public" }), e("user_agent_fp", "commonish", 0.1, { uaClass: "script" })] });
    const probe = node("p", { firstSeen: T + H, targets: [], timing: null, ents: [e("ip", "203.0.113.99", 0.001, { ipClass: "public" }), e("user_agent_fp", "commonish", 0.1, { uaClass: "script" })] });
    const r = clusterFindings([camp("c1", "203.0.113.1"), camp("c2", "203.0.113.2"), camp("c3", "203.0.113.3"), probe], CFG);
    expect(sizes(r)).toEqual([1, 1, 1, 1]);
  });

  it("bridge merges only when the finding links to each campaign at the bridge threshold", () => {
    const A = node("A", { targets: [], timing: null, ents: [e("principal", "arn:aws:iam::1:user/x", 0.01), e("netblock", "203.0.113.0/24", 0.01), e("user_agent_fp", "tool", 0.01, { uaClass: "script" })] });
    const B = node("B", { targets: [], timing: null, firstSeen: T + 1000, ents: [e("ip", "203.0.113.7", 0.001, { ipClass: "public" }), e("netblock", "203.0.113.0/24", 0.01), e("user_agent_fp", "tool", 0.01, { uaClass: "script" })] });
    const both = node("Z", { targets: [], timing: null, firstSeen: T + H, ents: [e("principal", "arn:aws:iam::1:user/x", 0.01), e("ip", "203.0.113.7", 0.001, { ipClass: "public" }), e("netblock", "203.0.113.0/24", 0.01), e("user_agent_fp", "tool", 0.01, { uaClass: "script" })] });
    // A and B themselves only share weak evidence of 2 kinds at 0.89 < 1.0 → separate until Z arrives
    const r = clusterFindings([A, B, both], CFG);
    expect(sizes(r)).toEqual([3]);
    expect(r.decisions.get("Z")).toMatchObject({ action: "bridge", campaignId: "A", absorb: ["B"] });
    // with only the strong entities (scores 1.0 each, below bridge 1.5) → attach to one, no merge
    const thin = { ...both, id: "Y", entities: both.entities.slice(0, 2) };
    const r2 = clusterFindings([A, B, thin], CFG);
    expect(sizes(r2)).toEqual([2, 1]);
    const d = r2.decisions.get("Y")!;
    expect(d.considered.some((c) => /bridge threshold not met/.test(c.why))).toBe(true);
  });

  it("private IPs only link inside the same account", () => {
    const p = (id: string, acct: string) => node(id, { targets: [], timing: null, accounts: [acct], ents: [e("ip", "10.0.0.5", null, { ipClass: "private" })] });
    expect(sizes(clusterFindings([p("a", "aws:111"), p("b", "aws:222")], CFG))).toEqual([1, 1]);
    expect(sizes(clusterFindings([p("a", "aws:111"), p("b", "aws:111")], CFG))).toEqual([2]);
  });

  it("time window", () => {
    const a = agent(0), b = { ...agent(1), id: "late", firstSeen: T + 100 * H, lastSeen: T + 100 * H };
    expect(sizes(clusterFindings([a, b], CFG))).toEqual([1, 1]);
    const d = assignFinding(b, [newAgg("A", a)], CFG);
    expect(d.considered[0]!.why).toBe("outside window");
  });

  it("size cap opens a continuation", () => {
    const cfg = CorrelationConfigSchema.parse({ maxFindings: 10 });
    const r = clusterFindings(Array.from({ length: 12 }, (_, i) => agent(i)), cfg);
    expect(sizes(r)).toEqual([10, 2]);
    expect(r.decisions.get("f10")).toMatchObject({ action: "new", continuationOf: "f0" });
  });

  it("deterministic regardless of input order", () => {
    const nodes = [...Array.from({ length: 6 }, (_, i) => agent(i)), node("x", { ents: [e("principal", "p@x.com")] })];
    const a = clusterFindings(nodes, CFG), b = clusterFindings([...nodes].reverse(), CFG);
    expect([...a.assignment].sort()).toEqual([...b.assignment].sort());
  });

  it("blocked entities and ceiling-prevalence entities contribute nothing", () => {
    const a = node("a", { ents: [e("ip", "203.0.113.5", 0.5, { ipClass: "public" })] });
    const l = scoreLink(node("b", { ents: [e("ip", "203.0.113.5", 0.5, { ipClass: "public" })], targets: [], timing: null }), newAgg("A", a), CFG);
    expect(l.reasons).toEqual([]);
  });
});

describe("multi-actor", () => {
  it("one identity from its one IP is not a campaign; two IPs or two identities are", async () => {
    const { isMultiActor } = await import("../src/index.js");
    const agg = (es: EntityObs[]) => ({ entities: new Map(es.map((x) => [`${x.type}:${x.value}`, x])) });
    expect(isMultiActor(agg([e("principal", "p"), e("ip", "203.0.113.1")]))).toBe(false);
    expect(isMultiActor(agg([e("ip", "203.0.113.1"), e("ip", "203.0.113.2")]))).toBe(true);
    expect(isMultiActor(agg([e("principal", "a"), e("principal", "b")]))).toBe(true);
    expect(isMultiActor(agg([e("netblock", "x"), e("user_agent_fp", "y")]))).toBe(false);
  });
});
