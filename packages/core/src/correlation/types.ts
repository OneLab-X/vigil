import type { EntityType } from "../entities/types.js";
import type { IpClass } from "../enrich/network.js";

/** An entity as the correlator sees it: identity + how common it is in the tenant (null = not known yet). */
export interface EntityObs {
  type: EntityType;
  value: string;
  /** entities.attributes.prevalence.ratio — share of actors seen with it; null while the tenant is cold */
  prevalence: number | null;
  /** for ip entities */
  ipClass?: IpClass | null;
  /** extra descriptive attribute used by weights (user_agent_fp ua_class) */
  uaClass?: string | null;
  /** human-readable label for explanations (e.g. the client family for a fingerprint) */
  label?: string | null;
}

export interface TimingSig { cv: number | null; rate: number | null }

/** One finding, reduced to what correlation needs. */
export interface FindingNode {
  id: string;
  ruleId: string;
  firstSeen: number;
  lastSeen: number;
  entities: EntityObs[];
  /** path templates / API actions in first-seen order (deduplicated) */
  targets: string[];
  timing: TimingSig | null;
  /** cloud account(s) the finding's events came from (provider:ref) */
  accounts: string[];
}

/** A campaign (incident) as an aggregate of the findings already attached to it. */
export interface CampaignAgg {
  id: string;
  firstSeen: number;
  lastSeen: number;
  findingCount: number;
  entities: Map<string, EntityObs>;
  targets: Set<string>;
  timings: TimingSig[];
  ruleIds: Set<string>;
  accounts: Set<string>;
}

export type LinkReason =
  | { kind: "shared_entity"; entity: { type: EntityType; value: string; label?: string }; strength: "strong" | "weak"; weight: number; prevalence: number | null }
  | { kind: "target_overlap"; similarity: number; shared: string[]; weight: number }
  | { kind: "timing"; a: TimingSig; b: TimingSig; weight: number }
  | { kind: "same_rule"; ruleId: string; weight: number };

export interface LinkScore { score: number; strong: boolean; weakKinds: number; reasons: LinkReason[] }

export type Decision =
  | { action: "new"; continuationOf?: string; considered: Array<{ campaignId: string; score: number; why: string }> }
  | { action: "attach"; campaignId: string; link: LinkScore; considered: Array<{ campaignId: string; score: number; why: string }> }
  | { action: "bridge"; campaignId: string; absorb: string[]; link: LinkScore; links: Record<string, LinkScore>; considered: Array<{ campaignId: string; score: number; why: string }> };

export const entityKey = (e: { type: string; value: string }) => `${e.type}:${e.value}`;
