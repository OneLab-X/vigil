import { readFileSync } from "node:fs";
import { isIP } from "node:net";

/**
 * Offline network enrichment. Vigil never calls out to an IP-intelligence service from a customer install:
 * address class and netblock are computed locally, and ASN data comes only from an operator-mounted dataset
 * (see `loadIpToAsnTsv`). With no dataset every ASN field is null — never guessed.
 */
export type IpClass = "public" | "private" | "loopback" | "link_local" | "cgnat" | "documentation" | "multicast" | "reserved" | "invalid";

export interface IpIntel { asn: number; org: string | null; country: string | null }
export interface IpIntelProvider { readonly source: string; lookup(ip: string): IpIntel | null }

export interface NetworkInfo {
  ip: string;
  version: 4 | 6;
  class: IpClass;
  /** /24 for IPv4, /48 for IPv6 — the unit rotating infrastructure most often shares. */
  netblock: string;
  intel: IpIntel | null;
  intelSource: string | null;
}

const v4ToInt = (ip: string) => ip.split(".").reduce((n, o) => (n << 8n) + BigInt(Number(o)), 0n);

function expandV6(ip: string): number[] | null {
  let s = ip.toLowerCase();
  const pct = s.indexOf("%");
  if (pct >= 0) s = s.slice(0, pct);
  // embedded IPv4 tail (::ffff:1.2.3.4)
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const o = v4[1]!.split(".").map(Number);
    s = s.slice(0, -v4[1]!.length) + `${((o[0]! << 8) | o[1]!).toString(16)}:${((o[2]! << 8) | o[3]!).toString(16)}`;
  }
  const [head, tail] = s.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined ? (tail ? tail.split(":") : []) : [];
  if (tail === undefined && h.length !== 8) return null;
  const fill = 8 - h.length - t.length;
  if (fill < 0) return null;
  const groups = [...h, ...Array(tail !== undefined ? fill : 0).fill("0"), ...t].map((g) => parseInt(g, 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}
const v6ToInt = (g: number[]) => g.reduce((n, x) => (n << 16n) + BigInt(x), 0n);

/** Canonical text form: IPv4 as-is (validated), IPv6 RFC 5952-ish compressed lowercase; IPv4-mapped → IPv4. */
export function canonicalIp(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim().replace(/^\[|\]$/g, "");
  const v = isIP(s.split("%")[0]!);
  if (v === 4) return s.split(".").map((o) => String(Number(o))).join(".");
  if (v !== 6) return null;
  const g = expandV6(s);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `${g[6]! >> 8}.${g[6]! & 255}.${g[7]! >> 8}.${g[7]! & 255}`;
  // longest run of zero groups (len ≥ 2) → "::"
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i; while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (best < 0) return hex.join(":");
  return `${hex.slice(0, best).join(":")}::${hex.slice(best + bestLen).join(":")}`;
}

function inV4(n: bigint, cidr: string): boolean {
  const [base, bits] = cidr.split("/");
  const b = BigInt(Number(bits));
  const mask = ((1n << b) - 1n) << (32n - b);
  return (n & mask) === (v4ToInt(base!) & mask);
}

function classifyV4(ip: string): IpClass {
  const n = v4ToInt(ip);
  if (inV4(n, "127.0.0.0/8")) return "loopback";
  if (inV4(n, "10.0.0.0/8") || inV4(n, "172.16.0.0/12") || inV4(n, "192.168.0.0/16")) return "private";
  if (inV4(n, "169.254.0.0/16")) return "link_local";
  if (inV4(n, "100.64.0.0/10")) return "cgnat";
  if (inV4(n, "192.0.2.0/24") || inV4(n, "198.51.100.0/24") || inV4(n, "203.0.113.0/24")) return "documentation";
  if (inV4(n, "224.0.0.0/4")) return "multicast";
  if (inV4(n, "0.0.0.0/8") || inV4(n, "240.0.0.0/4") || inV4(n, "192.0.0.0/24") || inV4(n, "198.18.0.0/15")) return "reserved";
  return "public";
}

function classifyV6(g: number[]): IpClass {
  if (g.every((x, i) => (i < 7 ? x === 0 : x === 1))) return "loopback";
  if (g.every((x) => x === 0)) return "reserved";
  if ((g[0]! & 0xfe00) === 0xfc00) return "private";
  if ((g[0]! & 0xffc0) === 0xfe80) return "link_local";
  if (g[0] === 0x2001 && g[1] === 0x0db8) return "documentation";
  if ((g[0]! & 0xff00) === 0xff00) return "multicast";
  return "public";
}

/** Address classes that must never link activity across accounts/tenants-of-origin (shared, non-routable space). */
export const NON_ROUTABLE: ReadonlySet<IpClass> = new Set(["private", "loopback", "link_local", "cgnat", "multicast", "reserved", "invalid"]);

/** Intel lookups only for routable space (documentation ranges included so demos and fixtures can be enriched). */
const INTEL_CLASSES: ReadonlySet<IpClass> = new Set(["public", "documentation"]);

export function networkInfo(raw: string | null | undefined, intel?: IpIntelProvider | null): NetworkInfo | null {
  const ip = canonicalIp(raw);
  if (!ip) return null;
  if (isIP(ip) === 4) {
    const o = ip.split(".");
    const cls = classifyV4(ip);
    const hit = INTEL_CLASSES.has(cls) && intel ? intel.lookup(ip) : null;
    return { ip, version: 4, class: cls, netblock: `${o[0]}.${o[1]}.${o[2]}.0/24`, intel: hit, intelSource: hit ? intel!.source : null };
  }
  const g = expandV6(ip)!;
  const cls = classifyV6(g);
  const hit = INTEL_CLASSES.has(cls) && intel ? intel.lookup(ip) : null;
  return { ip, version: 6, class: cls, netblock: `${canonicalIp(`${g.slice(0, 3).map((x) => x.toString(16)).join(":")}::`)}/48`, intel: hit, intelSource: hit ? intel!.source : null };
}

/** Numeric value of a canonical IP (IPv4 and IPv6 share one space by prefixing IPv4 with a version tag). */
function ipKey(ip: string): bigint | null {
  const c = canonicalIp(ip);
  if (!c) return null;
  if (isIP(c) === 4) return v4ToInt(c);
  const g = expandV6(c);
  return g ? (1n << 128n) | v6ToInt(g) : null;
}

/**
 * In-memory range table built from an "ip2asn"-style TSV:
 *   range_start <TAB> range_end <TAB> AS_number <TAB> country_code <TAB> AS_description
 * (the public-domain iptoasn.com format). Rows with AS 0 ("not routed") are skipped. Lookup is a binary search.
 */
export class RangeIpIntel implements IpIntelProvider {
  private starts: bigint[] = [];
  private ends: bigint[] = [];
  private vals: IpIntel[] = [];
  constructor(readonly source: string, rows: Iterable<{ start: string; end: string; intel: IpIntel }>) {
    const tmp: Array<{ s: bigint; e: bigint; v: IpIntel }> = [];
    for (const r of rows) {
      const s = ipKey(r.start), e = ipKey(r.end);
      if (s === null || e === null || e < s) continue;
      tmp.push({ s, e, v: r.intel });
    }
    tmp.sort((a, b) => (a.s < b.s ? -1 : a.s > b.s ? 1 : 0));
    for (const t of tmp) { this.starts.push(t.s); this.ends.push(t.e); this.vals.push(t.v); }
  }
  get size() { return this.starts.length; }
  lookup(ip: string): IpIntel | null {
    const k = ipKey(ip);
    if (k === null) return null;
    let lo = 0, hi = this.starts.length - 1, found = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.starts[mid]! <= k) { found = mid; lo = mid + 1; } else hi = mid - 1;
    }
    return found >= 0 && k <= this.ends[found]! ? this.vals[found]! : null;
  }
}

export function parseIpToAsnTsv(text: string): Array<{ start: string; end: string; intel: IpIntel }> {
  const out: Array<{ start: string; end: string; intel: IpIntel }> = [];
  for (const line of text.split("\n")) {
    if (!line || line.startsWith("#")) continue;
    const [start, end, asn, country, ...desc] = line.split("\t");
    const n = Number(asn);
    if (!start || !end || !Number.isInteger(n) || n <= 0) continue;
    const org = desc.join("\t").trim();
    out.push({ start, end, intel: { asn: n, org: org && org !== "Not routed" ? org.slice(0, 200) : null, country: country && country !== "None" ? country.slice(0, 2) : null } });
  }
  return out;
}

/** Load one or more TSV files (comma-separated paths). Source label includes file names for provenance. */
export function loadIpToAsnTsv(paths: string): RangeIpIntel {
  const files = paths.split(",").map((p) => p.trim()).filter(Boolean);
  const rows = files.flatMap((f) => parseIpToAsnTsv(readFileSync(f, "utf8")));
  return new RangeIpIntel(`ip2asn:${files.map((f) => f.split("/").pop()).join("+")}`, rows);
}
