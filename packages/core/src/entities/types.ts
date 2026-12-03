/**
 * Entities are typed, normalized identifiers extracted from canonical events. They are the nodes the
 * campaign correlator (Phase 3) links across. Values are derived deterministically from the event; nothing
 * is invented — an event without a field yields no entity for it.
 */
export const ENTITY_TYPES = [
  "ip", "netblock", "asn", "principal", "access_key", "user_agent_fp", "path_template", "resource", "account",
] as const;
export type EntityType = (typeof ENTITY_TYPES)[number];

/** actor = who acted, target = what was acted on, context = where it happened. */
export type EntityRole = "actor" | "target" | "context";

export interface EntityRef {
  type: EntityType;
  value: string;
  role: EntityRole;
  /** Small, non-sensitive descriptive attributes (merged into the entity row; latest wins). */
  attributes?: Record<string, string | number | boolean | null>;
  /**
   * false ⇒ derived entity: counted/upserted but not linked to each event (netblock and asn are reachable through
   * the ip entity's attributes; account through the event row). Default true.
   */
  link?: boolean;
}

/** Bump when extraction/normalization rules change so stored entities can be re-derived. */
export const ENTITY_EXTRACTOR_VERSION = 1;
