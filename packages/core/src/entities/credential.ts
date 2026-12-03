import { createHash } from "node:crypto";

/**
 * Credential identifiers (AWS access key ids, GCP service-account key names) are not secrets, but Vigil's redaction
 * policy keeps them out of normalized views and model prompts. For correlation only a stable reference is needed:
 * a truncated SHA-256 of the identifier plus the last 4 characters as a human hint.
 */
export interface CredentialRef { kind: string; id_hash: string; hint: string }

export function credentialRef(kind: string, id: string | null | undefined): CredentialRef | null {
  const v = typeof id === "string" ? id.trim() : "";
  if (!v) return null;
  return { kind, id_hash: createHash("sha256").update(`${kind}:${v}`).digest("hex").slice(0, 32), hint: v.slice(-4) };
}
