import type { CanonicalEvent } from "../types.js";
import { networkInfo, NON_ROUTABLE, type IpIntelProvider } from "../enrich/network.js";
import { templatePath } from "./path-template.js";
import { fingerprintUserAgent } from "./ua-fingerprint.js";
import type { EntityRef } from "./types.js";

const MAX_VALUE = 512;
// NUL is not storable in Postgres text/jsonb; strip it from untrusted input.
const clip = (s: string) => { const t = s.replace(/\u0000/g, ""); return t.length > MAX_VALUE ? t.slice(0, MAX_VALUE) : t; };

/** Emails / Google principals are case-insensitive; ARNs and opaque ids are not, so only those are lowercased. */
export function normalizePrincipal(p: string | null | undefined): string | null {
  if (typeof p !== "string") return null;
  let s = p.trim();
  if (!s) return null;
  s = s.replace(/^(user|serviceAccount|group|principal):/i, "");
  return clip(/^[^@\s]+@[^@\s]+$/.test(s) ? s.toLowerCase() : s);
}

export interface ExtractOptions { intel?: IpIntelProvider | null }

/**
 * Deterministically derive entities from a canonical event. Pure: same event (and same intel dataset) ⇒ same output.
 * Output is de-duplicated on (type, value, role).
 */
export function extractEntities(ev: Pick<CanonicalEvent, "sourceIp" | "destinationIp" | "principal" | "userAgent" | "urlPath" | "httpMethod" | "resourceId" | "resourceType" | "projectOrAccountReference" | "cloudProvider" | "normalized">, opts: ExtractOptions = {}): EntityRef[] {
  const out: EntityRef[] = [];
  const seen = new Set<string>();
  const add = (e: EntityRef) => {
    const k = `${e.type}\u0000${e.value}\u0000${e.role}`;
    if (!seen.has(k)) { seen.add(k); out.push(e); }
  };

  const src = networkInfo(ev.sourceIp, opts.intel);
  if (src) {
    // Shared, non-routable space is not a meaningful actor grouping beyond the single address.
    const routable = !NON_ROUTABLE.has(src.class);
    add({ type: "ip", value: src.ip, role: "actor", attributes: {
      ip_class: src.class, ip_version: src.version,
      netblock: routable ? src.netblock : null, asn: routable && src.intel ? `AS${src.intel.asn}` : null,
    } });
    if (routable) {
      add({ type: "netblock", value: src.netblock, role: "actor", link: false, attributes: { ip_version: src.version } });
      if (src.intel) add({ type: "asn", value: `AS${src.intel.asn}`, role: "actor", link: false, attributes: { org: src.intel.org, country: src.intel.country, source: src.intelSource } });
    }
  }
  const dst = networkInfo(ev.destinationIp, null);
  if (dst) add({ type: "ip", value: dst.ip, role: "target", attributes: { ip_class: dst.class, ip_version: dst.version } });

  const principal = normalizePrincipal(ev.principal);
  if (principal) add({ type: "principal", value: principal, role: "actor", attributes: { provider: ev.cloudProvider } });

  const cred = (ev.normalized as Record<string, any> | undefined)?.credential;
  if (cred && typeof cred.id_hash === "string" && /^[0-9a-f]{16,64}$/.test(cred.id_hash)) {
    add({ type: "access_key", value: `${String(cred.kind ?? "key").slice(0, 40)}:${cred.id_hash}`, role: "actor", attributes: { kind: cred.kind ?? null, hint: typeof cred.hint === "string" ? cred.hint.slice(-4) : null } });
  }

  if (typeof ev.userAgent === "string" && ev.userAgent.trim() && ev.userAgent.trim() !== "-") {
    const ua = fingerprintUserAgent(ev.userAgent);
    add({ type: "user_agent_fp", value: ua.fp, role: "actor", attributes: { ua_class: ua.class, family: ua.family, sample: clip(ev.userAgent.trim()).slice(0, 300) } });
  }

  const tpl = templatePath(ev.urlPath);
  if (tpl) add({ type: "path_template", value: clip(tpl), role: "target", attributes: ev.httpMethod ? { last_method: ev.httpMethod.toUpperCase().slice(0, 10) } : {} });

  if (typeof ev.resourceId === "string" && ev.resourceId.trim()) add({ type: "resource", value: clip(ev.resourceId.trim()), role: "target", attributes: { resource_type: ev.resourceType ?? null } });

  if (typeof ev.projectOrAccountReference === "string" && ev.projectOrAccountReference.trim()) {
    add({ type: "account", value: clip(`${ev.cloudProvider}:${ev.projectOrAccountReference.trim()}`), role: "context", link: false });
  }
  return out;
}
