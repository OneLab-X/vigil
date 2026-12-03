import type { RuleDefinition } from "./dsl.js";

const http = { field: "normalizedEventType", op: "eq", value: "http.request" } as const;
const cloudApi = { field: "categories", op: "contains", value: "cloud.api_call" } as const;

/**
 * Behavioural detections (rule kind "behavior"). They describe how an actor behaves — tempo, regularity, breadth,
 * adaptation after denial — which is how automated and AI-agent-driven operations show up, without claiming which
 * tool or model is responsible. Shipped DISABLED: thresholds are tuned against labelled campaign scenarios in
 * phase 8 before they are enabled by default. Owners can enable them per tenant today.
 */
export const BEHAVIOR_SEED_RULES: RuleDefinition[] = [
  {
    ruleId: "VGL-BHV-001", name: "Automated API enumeration",
    description: "One source walks sequential object ids under one endpoint (e.g. /api/users/1001, /1002, …) at machine tempo: enumeration score ≥ 0.6 plus a high request rate or machine-regular timing, within 15 minutes.",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "sourceIp", where: http, windowMinutes: 15, minEvents: 20, minMatched: 2,
      features: [
        { name: "enumeration_score", op: "gte", value: 0.6, required: true },
        { name: "request_rate_per_min", op: "gte", value: 5, required: false },
        { name: "interarrival_cv", op: "lte", value: 0.6, required: false },
      ],
    },
    conditions: {}, severity: "medium", confidence: 0.7, enabled: false,
    // reconnaissance only: walking ids is not evidence of data collection (that would wrongly advance the kill chain)
    mitre: [{ tactic: "Reconnaissance", technique: "T1595.003", name: "Wordlist Scanning" }],
  },
  {
    ruleId: "VGL-BHV-002", name: "Adaptive probing after denial",
    description: "A source keeps changing its request after being denied (401/403/429/blocked) — different path, method, parameters or client — rather than retrying blindly: ≥ 5 adaptive retries in 30 minutes covering at least half of its denials, or with a high denial rate.",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "sourceIp", windowMinutes: 30, minEvents: 10, minMatched: 2,
      features: [
        { name: "adaptive_retry_count", op: "gte", value: 5, required: true },
        { name: "adaptive_retry_ratio", op: "gte", value: 0.5, required: false },
        { name: "forbidden_ratio", op: "gte", value: 0.2, required: false },
      ],
    },
    conditions: {}, severity: "high", confidence: 0.7, enabled: false,
    mitre: [{ tactic: "Discovery", technique: "T1526", name: "Cloud Service Discovery" }, { tactic: "Initial Access", technique: "T1190", name: "Exploit Public-Facing Application" }],
  },
  {
    ruleId: "VGL-BHV-003", name: "Machine-regular credential stuffing",
    description: "≥ 10 authentication failures from one source in 15 minutes with machine-regular timing (interarrival CV ≤ 0.35) or across ≥ 5 different accounts.",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "sourceIp", where: { field: "categories", op: "in", value: ["auth.failure", "auth.success"] }, windowMinutes: 15, minEvents: 10, minMatched: 2,
      features: [
        { name: "auth_failure_count", op: "gte", value: 10, required: true },
        { name: "interarrival_cv", op: "lte", value: 0.35, required: false },
        { name: "distinct_principals", op: "gte", value: 5, required: false },
      ],
    },
    conditions: {}, severity: "high", confidence: 0.75, enabled: false,
    mitre: [{ tactic: "Credential Access", technique: "T1110.004", name: "Credential Stuffing" }, { tactic: "Credential Access", technique: "T1110.003", name: "Password Spraying" }],
  },
  {
    ruleId: "VGL-BHV-004", name: "Cloud permission probing",
    description: "One identity is denied on ≥ 5 different cloud APIs in 30 minutes while calling ≥ 10 distinct APIs or with ≥ 30 % of its calls denied — mapping what a credential can do.",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "principal", where: cloudApi, windowMinutes: 30, minEvents: 10, minMatched: 2,
      features: [
        { name: "denied_api_breadth", op: "gte", value: 5, required: true },
        { name: "permission_probe_ratio", op: "gte", value: 0.3, required: false },
        { name: "api_breadth", op: "gte", value: 10, required: false },
      ],
    },
    conditions: {}, severity: "high", confidence: 0.7, enabled: false,
    mitre: [{ tactic: "Discovery", technique: "T1580", name: "Cloud Infrastructure Discovery" }, { tactic: "Discovery", technique: "T1069.003", name: "Cloud Groups" }],
  },
  {
    ruleId: "VGL-BHV-005", name: "Credential discovery sweep",
    description: "One identity reads or lists secret stores, parameters, keys or token-minting APIs ≥ 3 times in 60 minutes across ≥ 5 distinct APIs.",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "principal", where: cloudApi, windowMinutes: 60, minEvents: 5, minMatched: 2,
      features: [
        { name: "credential_discovery_count", op: "gte", value: 3, required: true },
        { name: "api_breadth", op: "gte", value: 5, required: false },
      ],
    },
    conditions: {}, severity: "high", confidence: 0.7, enabled: false,
    mitre: [{ tactic: "Credential Access", technique: "T1552.005", name: "Cloud Instance Metadata API" }, { tactic: "Credential Access", technique: "T1555.006", name: "Cloud Secrets Management Stores" }],
  },
  {
    ruleId: "VGL-BHV-006", name: "IAM privilege exploration",
    description: "One identity enumerates IAM policies, roles and permissions (≥ 5 calls in 60 minutes) with unusually broad API use for this tenant (robust z ≥ 3, or ≥ 15 distinct APIs while the baseline is still learning).",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "principal", where: cloudApi, windowMinutes: 60, minEvents: 5, minMatched: 2,
      features: [
        { name: "privilege_exploration_count", op: "gte", value: 5, required: true },
        { name: "api_breadth", op: "z_gte", value: 3, fallback: 15, required: false },
      ],
    },
    conditions: {}, severity: "medium", confidence: 0.65, enabled: false,
    mitre: [{ tactic: "Discovery", technique: "T1087.004", name: "Cloud Account" }, { tactic: "Discovery", technique: "T1069.003", name: "Cloud Groups" }, { tactic: "Privilege Escalation", technique: "T1098", name: "Account Manipulation" }],
  },
  {
    ruleId: "VGL-BHV-007", name: "Low-and-slow enumeration",
    description: "A source stays under rate limits (≤ 1 request/minute over 24 hours) but its requests cover many missing paths, sequential ids or endpoints this tenant has never served — reconnaissance spread out to avoid burst detection.",
    provider: "any", eventSources: [],
    detectionQuery: {
      kind: "behavior", actor: "sourceIp", where: http, windowMinutes: 1440, minEvents: 30, minMatched: 2,
      features: [
        { name: "request_rate_per_min", op: "lte", value: 1, required: true },
        { name: "not_found_breadth", op: "gte", value: 20, required: false },
        { name: "enumeration_score", op: "gte", value: 0.6, required: false },
        { name: "novel_path_ratio", op: "gte", value: 0.5, required: false },
      ],
    },
    conditions: {}, severity: "medium", confidence: 0.6, enabled: false,
    mitre: [{ tactic: "Reconnaissance", technique: "T1595", name: "Active Scanning" }],
  },
];
