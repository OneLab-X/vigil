/**
 * Collapse concrete URL paths into templates so enumeration of many ids reads as one endpoint:
 *   /api/users/8812/orders/3f2a9c1e  →  /api/users/{int}/orders/{hex}
 * Deterministic; query strings and fragments are dropped; case is preserved (paths are case-sensitive).
 */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const INT = /^-?\d+$/;
const HEX = /^(?:0x)?[0-9a-f]{8,}$/i;
const EMAIL = /^[^@\s/]+@[^@\s/]+\.[^@\s/]+$/;
const DATE = /^\d{4}-\d{2}-\d{2}(?:[tT ][\d:.]+(?:z|Z|[+-]\d{2}:?\d{2})?)?$/;
const TOKEN = /^[A-Za-z0-9_\-=.~+]{20,}$/;
const MAX_SEGMENTS = 20;
const MAX_LEN = 300;

function templateSegment(raw: string): string {
  let s = raw;
  try { s = decodeURIComponent(raw); } catch { /* keep raw on malformed escapes */ }
  if (!s) return s;
  if (INT.test(s)) return "{int}";
  if (UUID.test(s)) return "{uuid}";
  if (DATE.test(s)) return "{date}";
  if (EMAIL.test(s)) return "{email}";
  if (HEX.test(s) && /\d/.test(s)) return "{hex}";
  // long opaque tokens (base64/ids) — require both letters and digits so long slugs stay readable
  if (TOKEN.test(s) && /\d/.test(s) && /[A-Za-z]/.test(s)) return "{token}";
  // file-like segment with numeric stem: report-2024.pdf → {int}.pdf is not useful; keep as-is
  return raw;
}

export function templatePath(path: string | null | undefined): string | null {
  if (typeof path !== "string" || !path) return null;
  let p = path;
  // absolute URL → path
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/]*(\/.*)?$/i.exec(p);
  if (m) p = m[1] ?? "/";
  p = p.split(/[?#]/, 1)[0] ?? "";
  if (!p.startsWith("/")) p = `/${p}`;
  const segs = p.split("/").slice(1).filter((s, i, a) => s !== "" || i === a.length - 1);
  const trailing = p.length > 1 && p.endsWith("/");
  const kept = segs.filter((s) => s !== "").slice(0, MAX_SEGMENTS).map(templateSegment);
  const truncated = segs.filter((s) => s !== "").length > MAX_SEGMENTS;
  let out = `/${kept.join("/")}${truncated ? "/{…}" : trailing && kept.length ? "/" : ""}`;
  if (out.length > MAX_LEN) out = `${out.slice(0, MAX_LEN)}{…}`;
  return out;
}
