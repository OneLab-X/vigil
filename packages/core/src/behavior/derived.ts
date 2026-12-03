import type { DetectableEvent } from "../types.js";
import { templatePath } from "../entities/path-template.js";
import { fingerprintUserAgent } from "../entities/ua-fingerprint.js";
import { networkInfo, NON_ROUTABLE } from "../enrich/network.js";

/**
 * Derived event fields, computed deterministically from the stored event (same functions as entity extraction in
 * packages/core/src/entities) and usable in rules as `derived.<name>`:
 *   derived.pathTemplate  /api/users/{int}
 *   derived.uaFp          user-agent fingerprint (16 hex)
 *   derived.uaClass       browser | cli | script | sdk | headless | bot | ai_agent_declared | empty | other
 *   derived.netblock      source /24 (IPv4) or /48 (IPv6); null for non-routable space
 *   derived.credential    "<kind>:<hash>" of the credential used (AWS access key / GCP SA key), never the key id
 */
export const DERIVED_FIELDS = ["pathTemplate", "uaFp", "uaClass", "netblock", "credential"] as const;
export type DerivedField = (typeof DERIVED_FIELDS)[number];

type Derived = Record<DerivedField, string | null>;

/**
 * Memo by distinct input string: logs repeat the same user agents, IPs and paths, so caching the pure derivations
 * per value (not per event) removes most of the cost. Bounded: a cache is dropped wholesale when it grows past
 * MEMO_MAX entries (results are pure, so dropping only costs recomputation).
 */
const MEMO_MAX = 50_000;
function memo<T>(fn: (k: string) => T): (k: string) => T {
  let m = new Map<string, T>();
  return (k) => {
    let v = m.get(k);
    if (v === undefined && !m.has(k)) {
      v = fn(k);
      if (m.size >= MEMO_MAX) m = new Map();
      m.set(k, v);
    }
    return v as T;
  };
}
const uaOf = memo((ua: string) => { const t = ua.trim(); return t && t !== "-" ? fingerprintUserAgent(t) : null; });
const tplOf = memo((p: string) => templatePath(p));
const netOf = memo((ip: string) => { const n = networkInfo(ip); return n && !NON_ROUTABLE.has(n.class) ? n.netblock : null; });

/** Lazily computed, per-event cached derived fields (only the fields a rule reads are ever computed). */
class LazyDerived implements Derived {
  constructor(private readonly ev: DetectableEvent) {}
  private _tpl?: string | null; private _ua?: ReturnType<typeof uaOf> | undefined; private _uaDone = false; private _net?: string | null; private _cred?: string | null;
  get pathTemplate() { return this._tpl !== undefined ? this._tpl : (this._tpl = typeof this.ev.urlPath === "string" ? tplOf(this.ev.urlPath) : null); }
  private ua() { if (!this._uaDone) { this._ua = typeof this.ev.userAgent === "string" ? uaOf(this.ev.userAgent) : null; this._uaDone = true; } return this._ua ?? null; }
  get uaFp() { return this.ua()?.fp ?? null; }
  get uaClass() { return this.ua()?.class ?? null; }
  get netblock() { return this._net !== undefined ? this._net : (this._net = typeof this.ev.sourceIp === "string" ? netOf(this.ev.sourceIp) : null); }
  get credential() {
    if (this._cred !== undefined) return this._cred;
    const c = (this.ev.normalized as Record<string, any> | undefined)?.credential;
    return (this._cred = c && typeof c.id_hash === "string" ? `${String(c.kind ?? "key")}:${c.id_hash}` : null);
  }
}

const cache = new WeakMap<object, Derived>();

export function derivedOf(ev: DetectableEvent): Derived {
  let d = cache.get(ev);
  if (!d) cache.set(ev, (d = new LazyDerived(ev)));
  return d;
}

export function derivedField(ev: DetectableEvent, name: string): string | null | undefined {
  return (DERIVED_FIELDS as readonly string[]).includes(name) ? derivedOf(ev)[name as DerivedField] : undefined;
}

/** Event time in ms, parsed once per event (ISO parsing dominates tight loops otherwise). */
const tsCache = new WeakMap<object, number>();
export function tsOf(ev: DetectableEvent): number {
  let t = tsCache.get(ev);
  if (t === undefined) tsCache.set(ev, (t = Date.parse(ev.eventTimestamp)));
  return t;
}
