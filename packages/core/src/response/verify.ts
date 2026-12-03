import type { InventorySnapshot } from "../exposure/types.js";
import type { VerifySpec } from "./types.js";

/**
 * Inventory-based verification: is the trust/grant (or public binding) the step removed still in the snapshot?
 * Returns null when the snapshot cannot answer (other provider).
 */
export function inventoryStillPresent(snap: InventorySnapshot, spec: VerifySpec): boolean | null {
  if (spec.kind === "inventory_absent") {
    if (snap.provider !== spec.provider) return null;
    const e = spec.edge;
    if (e.type === "trust") return snap.trusts.some((t) => t.from === e.from && t.to === e.to && t.via === e.via);
    return snap.grants.some((g) => g.principal === e.from && g.via === e.via && (g.scope === e.to || snap.assets.find((a) => a.key === e.to)?.ancestors.includes(g.scope)));
  }
  if (spec.kind === "public_absent") {
    if (snap.provider !== spec.provider) return null;
    return snap.exposures.some((x) => x.asset === spec.asset);
  }
  return null;
}
