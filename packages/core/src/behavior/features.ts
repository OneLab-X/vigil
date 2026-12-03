import type { DetectableEvent } from "../types.js";
import { derivedOf, tsOf } from "./derived.js";

/**
 * Behavioural features over one actor's events in one window. Pure and deterministic. They describe *how* an actor
 * behaves (tempo, regularity, breadth, adaptation) — the observable signature of automation — and never attempt to
 * identify which tool, model or framework is behind it.
 */
export const FEATURE_NAMES = [
  // volume & tempo
  "event_count", "request_rate_per_min", "interarrival_cv", "median_gap_seconds",
  // HTTP breadth, enumeration, errors
  "path_breadth", "distinct_paths", "enumeration_score", "not_found_ratio", "not_found_breadth", "forbidden_ratio",
  "error_ratio", "method_diversity", "novel_path_ratio",
  // adaptation
  "adaptive_retry_count", "adaptive_retry_ratio", "error_then_success",
  // cloud / identity
  "api_breadth", "denied_api_breadth", "permission_probe_ratio", "credential_discovery_count", "privilege_exploration_count",
  "auth_failure_count", "distinct_principals", "distinct_source_ips", "distinct_user_agents",
  // cross-actor (computed by the engine over all actors in the same window)
  "parallel_actors",
] as const;
export type FeatureName = (typeof FEATURE_NAMES)[number];
export type FeatureValues = Partial<Record<FeatureName, number | null>>;

export interface FeatureContext {
  /** Window start (ms). */
  windowStart: number;
  /** Tenant-wide first-seen time (ms) of a path template, if known (entities table). */
  templateFirstSeen?: (template: string) => number | undefined;
}

/** Retry of a denied request within this many ms counts as a follow-up. */
export const RETRY_WINDOW_MS = 30_000;
/** Interarrival statistics need at least this many gaps to mean anything. */
export const MIN_GAPS = 5;

const CRED_DISCOVERY = /(GetSecretValue|BatchGetSecretValue|ListSecrets|DescribeSecret|AccessSecretVersion|secretmanager\.versions\.access|ListAccessKeys|GetParameters?(ByPath)?$|DescribeParameters|GetCredentials|GenerateAccessToken|GenerateIdToken|SignBlob|SignJwt|serviceAccountKeys\.(list|get|create)|Microsoft\.KeyVault\/vaults\/secrets\/(read|getSecret)|listKeys|ListKeys$|GetSessionToken|GetFederationToken|GetLoginProfile|DescribeInstanceAttribute)/i;
const CRED_PATHS = /(\/latest\/(meta-data|api\/token)|\/computeMetadata\/|\/metadata\/identity|(^|\/)\.env(\.|$|\/)|\/\.git\/config|\/\.aws\/credentials|\/\.docker\/config\.json|\/\.npmrc|\/\.netrc|\/id_rsa)/i;
const PRIV_EXPLORE = /(GetAccountAuthorizationDetails|ListAttached(User|Role|Group)Policies|List(User|Role|Group)Policies|GetPolicy(Version)?$|ListPolicies|ListPolicyVersions|ListRoles|GetRole(Policy)?$|ListUsers|ListGroupsForUser|SimulatePrincipalPolicy|SimulateCustomPolicy|GetIamPolicy|getIamPolicy|testIamPermissions|roles\.(list|get)|serviceAccounts\.(list|getIamPolicy)|ListServiceAccounts|QueryGrantableRoles|Microsoft\.Authorization\/(roleAssignments|roleDefinitions)\/read|ListEntitiesForPolicy|GetContextKeysFor)/i;

const ms = tsOf;
const isHttp = (e: DetectableEvent) => e.httpStatus !== null && e.httpStatus !== undefined;
const cats = (e: DetectableEvent) => (e.categories ?? []) as string[];
const isCloudApi = (e: DetectableEvent) => cats(e).includes("cloud.api_call");

export function isDenied(e: DetectableEvent): boolean {
  if (e.httpStatus === 401 || e.httpStatus === 403 || e.httpStatus === 429) return true;
  if (e.status === "blocked") return true;
  const c = cats(e);
  return c.includes("policy.denied") || c.includes("auth.failure");
}
export function isSuccess(e: DetectableEvent): boolean {
  if (isHttp(e)) return e.httpStatus! >= 200 && e.httpStatus! < 400;
  return e.status === "success";
}
/** What the actor was trying to reach: path template for HTTP, API action otherwise. */
const targetKey = (e: DetectableEvent) => derivedOf(e).pathTemplate ?? (e.action ? `action:${e.action}` : null);
const query = (e: DetectableEvent) => {
  const q = (e.normalized as any)?.http?.query;
  return typeof q === "string" ? q : null;
};

const round = (n: number, d = 4) => Math.round(n * 10 ** d) / 10 ** d;
const ratio = (a: number, b: number) => (b > 0 ? round(a / b) : null);
function median(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

/**
 * Sequential-id enumeration: within one path template, the integer ids requested are mostly adjacent (diff 1–3).
 * Returns the best score over templates with ≥ 5 distinct ids (0 when no template qualifies).
 */
export function enumerationScore(evs: DetectableEvent[]): number {
  const ids = new Map<string, Set<number>>();
  for (const e of evs) {
    const tpl = derivedOf(e).pathTemplate;
    if (!tpl || !tpl.includes("{int}") || typeof e.urlPath !== "string") continue;
    const tSegs = tpl.split("/");
    const pSegs = e.urlPath.split(/[?#]/, 1)[0]!.split("/").filter((s, i) => i === 0 || s !== "");
    const at = tSegs.indexOf("{int}");
    const n = Number(pSegs[at]);
    if (!Number.isSafeInteger(n)) continue;
    let set = ids.get(tpl);
    if (!set) ids.set(tpl, (set = new Set()));
    set.add(n);
  }
  let best = 0;
  for (const set of ids.values()) {
    if (set.size < 5) continue;
    const s = [...set].sort((a, b) => a - b);
    let adj = 0;
    for (let i = 1; i < s.length; i++) if (s[i]! - s[i - 1]! <= 3) adj++;
    best = Math.max(best, adj / (s.length - 1));
  }
  return round(best);
}

/** Denied request followed within RETRY_WINDOW_MS by a *changed* request to the same target (not a blind retry). */
export function adaptiveRetries(sorted: DetectableEvent[]): { denials: number; adaptive: number } {
  let denials = 0, adaptive = 0;
  for (let i = 0; i < sorted.length; i++) {
    const a = sorted[i]!;
    if (!isDenied(a)) continue;
    denials++;
    const key = targetKey(a);
    if (!key) continue;
    const t = ms(a);
    for (let j = i + 1; j < sorted.length && ms(sorted[j]!) - t <= RETRY_WINDOW_MS; j++) {
      const b = sorted[j]!;
      if (targetKey(b) !== key) continue;
      const mutated = b.urlPath !== a.urlPath || b.httpMethod !== a.httpMethod || derivedOf(b).uaFp !== derivedOf(a).uaFp || query(b) !== query(a)
        || JSON.stringify((b.normalized as any)?.aws?.request_parameters ?? null) !== JSON.stringify((a.normalized as any)?.aws?.request_parameters ?? null);
      if (mutated) { adaptive++; break; }
    }
  }
  return { denials, adaptive };
}

type Calc = (sorted: DetectableEvent[], ctx: FeatureContext) => number | null;

const CALC: Record<Exclude<FeatureName, "parallel_actors">, Calc> = {
  event_count: (s) => s.length,
  request_rate_per_min: (s) => {
    if (!s.length) return null;
    const span = (ms(s[s.length - 1]!) - ms(s[0]!)) / 60_000;
    return round(s.length / Math.max(span, 1), 3);
  },
  interarrival_cv: (s) => {
    if (s.length < MIN_GAPS + 1) return null;
    const gaps: number[] = [];
    for (let i = 1; i < s.length; i++) gaps.push(ms(s[i]!) - ms(s[i - 1]!));
    const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
    if (mean <= 0) return 0;
    const sd = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length);
    return round(sd / mean);
  },
  median_gap_seconds: (s) => {
    if (s.length < 2) return null;
    const gaps: number[] = [];
    for (let i = 1; i < s.length; i++) gaps.push((ms(s[i]!) - ms(s[i - 1]!)) / 1000);
    return round(median(gaps)!, 3);
  },
  path_breadth: (s) => new Set(s.map((e) => derivedOf(e).pathTemplate).filter(Boolean)).size,
  distinct_paths: (s) => new Set(s.map((e) => e.urlPath).filter(Boolean)).size,
  enumeration_score: (s) => enumerationScore(s),
  not_found_ratio: (s) => { const h = s.filter(isHttp); return ratio(h.filter((e) => e.httpStatus === 404).length, h.length); },
  not_found_breadth: (s) => new Set(s.filter((e) => e.httpStatus === 404).map((e) => e.urlPath)).size,
  forbidden_ratio: (s) => { const h = s.filter(isHttp); return ratio(h.filter((e) => e.httpStatus === 401 || e.httpStatus === 403).length, h.length); },
  error_ratio: (s) => {
    const h = s.filter(isHttp);
    if (h.length) return ratio(h.filter((e) => e.httpStatus! >= 400).length, h.length);
    return ratio(s.filter((e) => e.status === "failure" || e.status === "blocked").length, s.length);
  },
  method_diversity: (s) => new Set(s.map((e) => e.httpMethod?.toUpperCase()).filter(Boolean)).size,
  novel_path_ratio: (s, ctx) => {
    if (!ctx.templateFirstSeen) return null;
    const tpls = [...new Set(s.map((e) => derivedOf(e).pathTemplate).filter((t): t is string => !!t))];
    if (!tpls.length) return null;
    return ratio(tpls.filter((t) => { const f = ctx.templateFirstSeen!(t); return f === undefined || f >= ctx.windowStart; }).length, tpls.length);
  },
  adaptive_retry_count: (s) => adaptiveRetries(s).adaptive,
  adaptive_retry_ratio: (s) => { const r = adaptiveRetries(s); return ratio(r.adaptive, r.denials); },
  error_then_success: (s) => {
    const denied = new Set<string>(), flipped = new Set<string>();
    for (const e of s) {
      const k = targetKey(e);
      if (!k) continue;
      if (isDenied(e)) denied.add(k);
      else if (denied.has(k) && isSuccess(e)) flipped.add(k);
    }
    return flipped.size;
  },
  api_breadth: (s) => new Set(s.filter(isCloudApi).map((e) => e.action).filter(Boolean)).size,
  denied_api_breadth: (s) => new Set(s.filter((e) => isCloudApi(e) && isDenied(e)).map((e) => e.action).filter(Boolean)).size,
  permission_probe_ratio: (s) => { const c = s.filter(isCloudApi); return ratio(c.filter(isDenied).length, c.length); },
  credential_discovery_count: (s) => s.filter((e) => (typeof e.action === "string" && CRED_DISCOVERY.test(e.action)) || (typeof e.urlPath === "string" && CRED_PATHS.test(e.urlPath))).length,
  privilege_exploration_count: (s) => s.filter((e) => typeof e.action === "string" && PRIV_EXPLORE.test(e.action)).length,
  auth_failure_count: (s) => s.filter((e) => cats(e).includes("auth.failure")).length,
  distinct_principals: (s) => new Set(s.map((e) => e.principal).filter(Boolean)).size,
  distinct_source_ips: (s) => new Set(s.map((e) => e.sourceIp).filter(Boolean)).size,
  distinct_user_agents: (s) => new Set(s.map((e) => derivedOf(e).uaFp).filter(Boolean)).size,
};

/** Compute the requested features for one actor-window. `events` may be unsorted. `parallel_actors` is not computed here. */
export function computeFeatures(events: DetectableEvent[], names: readonly FeatureName[], ctx: FeatureContext): FeatureValues {
  const sorted = [...events].sort((a, b) => ms(a) - ms(b) || a.id.localeCompare(b.id));
  const out: FeatureValues = {};
  for (const n of names) if (n !== "parallel_actors") out[n] = CALC[n](sorted, ctx);
  return out;
}

/** Path-template set of an actor-window (input to parallel_actors). */
export const templateSet = (events: DetectableEvent[]) => new Set(events.map((e) => derivedOf(e).pathTemplate ?? (e.action ? `action:${e.action}` : null)).filter((x): x is string => !!x));

/**
 * parallel_actors: for each actor, how many *other* actors in the same window targeted a largely overlapping set
 * (Jaccard ≥ 0.5, both with ≥ 3 targets). Distributed workers sharing one task list look like this. Capped work:
 * at most `maxActors` actors are compared (the rest get null).
 */
export function parallelActors(sets: Map<string, Set<string>>, maxActors = 500): Map<string, number | null> {
  const keys = [...sets.keys()].sort();
  const out = new Map<string, number | null>();
  const eligible = keys.filter((k) => sets.get(k)!.size >= 3).slice(0, maxActors);
  const elig = new Set(eligible);
  for (const k of keys) out.set(k, elig.has(k) ? 0 : sets.get(k)!.size >= 3 ? null : 0);
  for (let i = 0; i < eligible.length; i++) {
    const a = sets.get(eligible[i]!)!;
    for (let j = i + 1; j < eligible.length; j++) {
      const b = sets.get(eligible[j]!)!;
      let inter = 0;
      for (const x of a) if (b.has(x)) inter++;
      if (inter / (a.size + b.size - inter) >= 0.5) {
        out.set(eligible[i]!, (out.get(eligible[i]!) ?? 0) + 1);
        out.set(eligible[j]!, (out.get(eligible[j]!) ?? 0) + 1);
      }
    }
  }
  return out;
}
