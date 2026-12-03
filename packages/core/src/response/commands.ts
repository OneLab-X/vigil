import { canonicalIp } from "../enrich/network.js";

/**
 * Copy-ready commands for a human to run. Vigil never executes them. Every value interpolated from telemetry or
 * inventory is validated for its kind and POSIX single-quoted; anything Vigil does not know (key ids, WAF ids,
 * priorities, new secret values) is left as an explicit <PLACEHOLDER>. A value that fails validation yields no command.
 */
export class UnsafeValue extends Error {}

const CTRL = /[\u0000-\u001f\u007f]/;
/** POSIX shell single-quoting. */
export function q(v: string): string {
  if (CTRL.test(v)) throw new UnsafeValue("control characters");
  return `'${v.replace(/'/g, `'\\''`)}'`;
}
export const isEmail = (v: string) => /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v);
export const isArn = (v: string) => /^arn:aws[\w-]*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[\w+=,.@/:-]+$/.test(v);
export const isGuid = (v: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const SAFE_NAME = /^[\w.:@/+=,-]{1,512}$/;

export function ipValue(v: string): string {
  const c = canonicalIp(v);
  if (!c) throw new UnsafeValue(`not an IP: ${v}`);
  return c;
}
export function principalValue(v: string): string {
  if (isEmail(v) || isArn(v) || isGuid(v)) return v;
  throw new UnsafeValue(`not a principal: ${v}`);
}
export function nameValue(v: string): string {
  if (!SAFE_NAME.test(v)) throw new UnsafeValue(`unsafe name: ${v}`);
  return v;
}
export const cidr = (ip: string) => (ip.includes(":") ? `${ip}/128` : `${ip}/32`);

/** Render a command, or null when a value fails validation (the step keeps its manual instructions). */
export function render(f: () => string): string | null {
  try { return f(); } catch (e) { if (e instanceof UnsafeValue) return null; throw e; }
}

/** GCP member string for a principal key. */
export function gcpMember(v: string): string {
  const p = principalValue(v);
  return /\.gserviceaccount\.com$/.test(p) ? `serviceAccount:${p}` : `user:${p}`;
}
/** //storage.googleapis.com/bucket → bucket; //secretmanager…/secrets/x → x; service-account emails unchanged. */
export const gcpShort = (key: string) => nameValue(key.replace(/^\/\/[^/]+\//, "").split("/").pop() ?? key);
export const awsName = (arn: string) => nameValue(principalValue(arn).split("/").pop()!);
