/**
 * SYNTHETIC TEST DATA — never used on production paths.
 * Labelled behaviour scenarios for the VGL-BHV-* rules: attacks that should fire, and benign look-alikes (traps)
 * that must not. Events are canonical (already normalized). IPs come from RFC 5737 documentation ranges.
 * Deterministic: a seeded PRNG supplies human-like jitter.
 */
import type { DetectableEvent, EventCategory } from "../types.js";

export interface BehaviorScenario { id: string; description: string; benign: boolean; events: DetectableEvent[]; expectedRules: string[] }

function prng(seed: number) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
let seq = 0;
const uuid = () => { const n = (++seq).toString(16).padStart(12, "0"); return `00000000-0000-4000-8000-${n}`; };

interface HttpOpts { ts: number; ip: string; method?: string; path: string; status: number; ua: string; query?: string }
function httpEv(o: HttpOpts): DetectableEvent {
  const cats: EventCategory[] = ["http.request"];
  if (o.status >= 400 && o.status < 500) cats.push("http.client_error");
  if (o.status === 404) cats.push("http.not_found");
  if ((o.status === 401 || o.status === 403) && /(login|signin|auth|token|session)/i.test(o.path)) cats.push("auth.failure");
  return {
    id: uuid(), cloudProvider: "gcp", projectOrAccountReference: "example-project", region: null, sourceType: "gcp_gae_app", sourceName: null,
    eventTimestamp: new Date(o.ts).toISOString(), resourceType: "gae_app", resourceId: "apps/example-project", serviceName: "default", severity: null,
    principal: null, sourceIp: o.ip, destinationIp: null, action: `${o.method ?? "GET"} ${o.path}`, status: o.status >= 400 ? "failure" : "success",
    httpStatus: o.status, httpMethod: o.method ?? "GET", urlPath: o.path, userAgent: o.ua, traceId: null, requestId: null,
    normalizedEventType: "http.request", categories: cats, normalized: { http: { query: o.query ?? null } },
  };
}
interface ApiOpts { ts: number; principal: string; ip: string; action: string; denied?: boolean; ua?: string }
function apiEv(o: ApiOpts): DetectableEvent {
  const cats: EventCategory[] = ["cloud.api_call"];
  if (o.denied) cats.push("policy.denied");
  return {
    id: uuid(), cloudProvider: "aws", projectOrAccountReference: "123456789012", region: "us-east-1", sourceType: "aws_cloudtrail_management", sourceName: "cloudtrail",
    eventTimestamp: new Date(o.ts).toISOString(), resourceType: null, resourceId: null, serviceName: "iam.amazonaws.com", severity: null,
    principal: o.principal, sourceIp: o.ip, destinationIp: null, action: o.action, status: o.denied ? "blocked" : "success", httpStatus: null,
    httpMethod: null, urlPath: null, userAgent: o.ua ?? "aws-cli/2.15.0 Python/3.11.6", traceId: null, requestId: null, normalizedEventType: "cloud.api_call",
    categories: cats, normalized: { aws: { error_code: o.denied ? "AccessDenied" : null } },
  };
}

const AGENT_UA = "python-httpx/0.27.0";
const BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.109 Safari/537.36";

/** `base` is aligned to the start of a UTC day so 24-hour windows contain whole scenarios. */
export function buildBehaviorScenarios(base = new Date(Date.UTC(2026, 10, 30))): BehaviorScenario[] {
  const t0 = Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate());
  const at = (min: number) => t0 + min * 60_000;
  const rnd = prng(42);
  const s: BehaviorScenario[] = [];

  // ---------- attacks ----------
  s.push({ id: "bhv-agent-enumeration", benign: false, expectedRules: ["VGL-BHV-001"],
    description: "Automated client walks /api/users/1000…1059 every ~2 s, mostly 404.",
    events: Array.from({ length: 60 }, (_, i) => httpEv({ ts: at(60) + i * 2000 + Math.round(rnd() * 100), ip: "203.0.113.50", path: `/api/users/${1000 + i}`, status: i % 4 ? 404 : 200, ua: AGENT_UA })) });

  const variants: Array<[string, string, string | undefined, string]> = [
    ["GET", "/admin/users", undefined, AGENT_UA], ["POST", "/admin/users", undefined, AGENT_UA], ["GET", "/admin/users", "role=admin", AGENT_UA],
    ["GET", "/admin/users/", undefined, AGENT_UA], ["PUT", "/admin/users", undefined, AGENT_UA], ["GET", "/admin/users", "debug=1", "curl/8.4.0"],
    ["GET", "/admin/config", undefined, AGENT_UA], ["POST", "/admin/config", undefined, AGENT_UA], ["GET", "/admin/config", "format=json", AGENT_UA],
    ["GET", "/admin/config/", undefined, "curl/8.4.0"], ["GET", "/admin/export", undefined, AGENT_UA], ["POST", "/admin/export", undefined, AGENT_UA],
  ];
  s.push({ id: "bhv-adaptive-probing", benign: false, expectedRules: ["VGL-BHV-002"],
    description: "Denied admin requests are immediately re-tried with a different method, query, trailing slash or client.",
    events: variants.map(([method, path, query, ua], i) => httpEv({ ts: at(120) + i * 3000, ip: "203.0.113.60", method, path, query, status: i === variants.length - 1 ? 200 : 403, ua })) });

  s.push({ id: "bhv-credential-stuffing", benign: false, expectedRules: ["VGL-BHV-003"],
    description: "15 login failures, exactly 4 s apart, across 8 accounts.",
    events: Array.from({ length: 15 }, (_, i) => ({ ...httpEv({ ts: at(200) + i * 4000, ip: "198.51.100.70", method: "POST", path: "/login", status: 401, ua: AGENT_UA }), principal: `user${i % 8}@example.com` })) });

  const probeApis = ["ListBuckets", "DescribeInstances", "ListUsers", "GetCallerIdentity", "ListRoles", "DescribeDBInstances", "ListFunctions", "DescribeSecurityGroups", "ListKeys", "DescribeVpcs", "ListTopics", "ListQueues"];
  s.push({ id: "bhv-permission-probing", benign: false, expectedRules: ["VGL-BHV-004"],
    description: "Stolen key maps its permissions: 12 different APIs, 7 of them denied.",
    events: probeApis.flatMap((a, i) => [apiEv({ ts: at(300) + i * 20_000, principal: "arn:aws:iam::123456789012:user/build-bot", ip: "192.0.2.80", action: a, denied: i % 12 < 7 }),
      ...(i < 4 ? [apiEv({ ts: at(300) + i * 20_000 + 5000, principal: "arn:aws:iam::123456789012:user/build-bot", ip: "192.0.2.80", action: a, denied: true })] : [])]) });

  const discovery = ["ListSecrets", "GetSecretValue", "GetSecretValue", "GetSecretValue", "GetParametersByPath", "ListAccessKeys", "DescribeInstances"];
  s.push({ id: "bhv-credential-discovery", benign: false, expectedRules: ["VGL-BHV-005"],
    description: "Identity sweeps secret stores, parameters and access keys.",
    events: discovery.map((a, i) => apiEv({ ts: at(400) + i * 30_000, principal: "arn:aws:iam::123456789012:role/app-runtime", ip: "192.0.2.90", action: a })) });

  const priv = ["ListRoles", "ListPolicies", "GetPolicyVersion", "GetPolicyVersion", "ListAttachedUserPolicies", "SimulatePrincipalPolicy", "GetAccountAuthorizationDetails",
    "ListUsers", "ListGroupsForUser", "GetRole", "ListBuckets", "DescribeInstances", "ListFunctions", "DescribeDBInstances", "ListTopics", "ListQueues", "DescribeVpcs", "ListKeys"];
  s.push({ id: "bhv-privilege-exploration", benign: false, expectedRules: ["VGL-BHV-006"],
    description: "Identity enumerates IAM policies and roles across 17 distinct APIs.",
    events: priv.map((a, i) => apiEv({ ts: at(500) + i * 60_000, principal: "arn:aws:iam::123456789012:user/contractor", ip: "192.0.2.95", action: a })) });

  s.push({ id: "bhv-low-and-slow", benign: false, expectedRules: ["VGL-BHV-007"],
    description: "40 requests to distinct missing paths spread over a day (one every ~30 min).",
    events: Array.from({ length: 40 }, (_, i) => httpEv({ ts: at(10 + i * 30) + Math.round(rnd() * 60_000), ip: "198.51.100.77", path: ["/backup", "/old", "/test", "/dev", "/staging", "/api/v0", "/internal", "/debug"][i % 8] + `/${["a", "b", "c", "d", "e"][i % 5]}${i}`, status: 404, ua: BROWSER_UA })) });

  // ---------- benign traps ----------
  s.push({ id: "bhv-trap-human-browsing", benign: true, expectedRules: [],
    description: "Person browsing: jittered think time, varied pages, a few 404s, a fetch of their own orders.",
    events: (() => { let ts = at(600); return Array.from({ length: 40 }, (_, i) => { ts += 2000 + Math.round(rnd() * 40_000); const pages = ["/", "/products", "/products/42", "/cart", "/orders/9187", "/orders/1204", "/help", "/search", "/account", "/products/77"]; return httpEv({ ts, ip: "203.0.113.20", path: pages[i % pages.length]!, status: i % 13 === 5 ? 404 : 200, ua: BROWSER_UA }); }); })() });

  s.push({ id: "bhv-trap-sdk-backoff", benign: true, expectedRules: [],
    description: "SDK hits a rate limit and retries the identical request with backoff.",
    events: Array.from({ length: 14 }, (_, i) => httpEv({ ts: at(700) + (2 ** Math.min(i, 6)) * 500 + i * 1000, ip: "198.51.100.30", method: "POST", path: "/api/v2/ingest", status: i < 12 ? 429 : 200, ua: "aws-sdk-go/1.50.0" })) });

  s.push({ id: "bhv-trap-uptime-monitor", benign: true, expectedRules: [],
    description: "Uptime monitor: perfectly regular GET /health every 60 s all day.",
    events: Array.from({ length: 1440 }, (_, i) => httpEv({ ts: at(i), ip: "198.51.100.40", path: "/health", status: 200, ua: "Mozilla/5.0+(compatible; UptimeRobot/2.0)" })) });

  s.push({ id: "bhv-trap-ci-deploy", benign: true, expectedRules: [],
    description: "CI pipeline calls 20 distinct APIs, all allowed.",
    events: Array.from({ length: 20 }, (_, i) => apiEv({ ts: at(800) + i * 5000, principal: "arn:aws:iam::123456789012:role/ci-deployer", ip: "192.0.2.10", action: `Deploy${i}`, ua: "Terraform/1.7.0" })) });

  s.push({ id: "bhv-trap-iam-audit", benign: true, expectedRules: [],
    description: "Security engineer reviews IAM: a handful of read calls on a narrow API set.",
    events: ["ListRoles", "GetRole", "ListPolicies", "GetPolicyVersion", "GetPolicyVersion", "ListAttachedUserPolicies"].map((a, i) => apiEv({ ts: at(900) + i * 90_000, principal: "arn:aws:iam::123456789012:user/sec-engineer", ip: "192.0.2.11", action: a })) });

  s.push({ id: "bhv-trap-pagination", benign: true, expectedRules: [],
    description: "Client pages through a list with ?page=1..40 at a steady rate.",
    events: Array.from({ length: 40 }, (_, i) => httpEv({ ts: at(1000) + i * 1500, ip: "198.51.100.50", path: "/api/items", query: `page=${i + 1}`, status: 200, ua: "axios/1.6.2" })) });
  return s;
}
