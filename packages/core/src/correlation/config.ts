/**
 * Correlation weights and thresholds. Versioned: every link records CORRELATION_VERSION so a later change is
 * explainable. Tenants may override numbers via settings (validated by CorrelationConfigSchema).
 */
import { z } from "zod";

export const CORRELATION_VERSION = 1;

export const CorrelationConfigSchema = z.object({
  /** score needed to attach a finding to a campaign */
  mergeThreshold: z.number().min(0.1).max(10).default(1.0),
  /** score needed (against every campaign involved) to merge two existing campaigns through one finding */
  bridgeThreshold: z.number().min(0.1).max(10).default(1.5),
  /** max gap between a finding and a campaign's activity */
  windowHours: z.number().int().min(1).max(30 * 24).default(72),
  /** a campaign at this many findings stops absorbing; new activity opens a continuation */
  maxFindings: z.number().int().min(10).max(10_000).default(500),
  /** entities at or above this prevalence never link (shared NAT, CDN, common UA) */
  prevalenceCeiling: z.number().min(0).max(1).default(0.2),
  /** multiplier for weak entities whose prevalence is unknown (cold tenant) */
  coldFactor: z.number().min(0).max(1).default(0.6),
  /** an ip with prevalence below this (or unknown) is a strong link, like legacy single-key correlation */
  strongIpPrevalence: z.number().min(0).max(1).default(0.02),
  /** a resource below this prevalence is rare enough to be a strong link */
  rareResourcePrevalence: z.number().min(0).max(1).default(0.05),
  weights: z.object({
    ip_weak: z.number().default(0.5),
    user_agent_fp: z.number().default(0.5),
    netblock: z.number().default(0.4),
    asn: z.number().default(0.2),
    resource_weak: z.number().default(0.15),
    path_template: z.number().default(0.1),
    target_overlap: z.number().default(0.5),
    timing: z.number().default(0.2),
    same_rule: z.number().default(0.1),
  }).default({ ip_weak: 0.5, user_agent_fp: 0.5, netblock: 0.4, asn: 0.2, resource_weak: 0.15, path_template: 0.1, target_overlap: 0.5, timing: 0.2, same_rule: 0.1 }),
});
export type CorrelationConfig = z.infer<typeof CorrelationConfigSchema>;
export const DEFAULT_CORRELATION_CONFIG: CorrelationConfig = CorrelationConfigSchema.parse({});
