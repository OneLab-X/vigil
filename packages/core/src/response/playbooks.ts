import type { Playbook } from "./types.js";

/**
 * Built-in response playbooks. Tenants can add new versions (edits never overwrite seeds; new seed ids are synced to
 * existing tenants). Steps are recommendations for people: Vigil generates copy-ready commands but never runs them.
 */
export const SEED_PLAYBOOKS: Playbook[] = [
  {
    playbookId: "PB-PATH-CUT", name: "Cut reachable attack paths", order: 10,
    description: "For each attack path the incident's identities could take next, remove the permission or trust that enables the next hop.",
    triggers: { signals: ["path_cut"] },
    steps: [{
      key: "cut", title: "Remove the permission that enables the next hop", target: "path_cut", owner_role: "admin", verify: "inventory_absent",
      why: "The incident's identities can reach a more sensitive target through this permission; removing it stops that path regardless of what the attacker does next.",
      risk: "Workloads that legitimately use this permission will fail. Check recent use of the binding/trust before removing it.",
      rollback: "Re-add the same binding or trust statement (the exact values are in the step target).",
      instructions: "Confirm with the owner of the target identity, remove the binding/trust, then run inventory again (Connections → Inventory → Run now) so Vigil can verify it is gone.",
    }],
  },
  {
    playbookId: "PB-CRED-COMPROMISE", name: "Contain compromised credentials", order: 20,
    description: "Identities in the incident used credentials in a way consistent with compromise: disable keys, revoke sessions, rotate what they read.",
    triggers: { rules: ["VGL-BHV-005", "VGL-IAM-002", "VGL-AUTH-001", "VGL-BHV-003", "VGL-AWS-001"], techniques: ["T1552", "T1555", "T1110", "T1078", "T1098.001"], stages: ["credential_access", "privilege_escalation", "lateral_movement", "collection", "exfiltration", "impact"], signals: ["credential_seen"] },
    steps: [
      {
        key: "disable-keys", title: "Disable the identities' keys and revoke active sessions", target: "principals", owner_role: "admin", verify: "no_activity",
        why: "Stops further use of the credentials seen in this incident, including sessions already issued.",
        risk: "Applications using these identities stop working until new credentials are issued.",
        rollback: "Re-enable the disabled keys (they are disabled, not deleted) or issue new ones.",
        instructions: "List the identity's keys, disable the ones not created by your deployment pipeline, revoke sessions, and issue a new key only after the investigation is closed.",
      },
      {
        key: "rotate-secrets", title: "Rotate secrets the identities could read", target: "secrets_read", owner_role: "admin", verify: "manual",
        why: "Secrets readable by a compromised identity must be treated as exposed.",
        risk: "Consumers of the secret need the new value; plan a coordinated rollout.",
        rollback: "Re-enable the previous secret version (keep it disabled, not destroyed, until the rollout is done).",
        instructions: "Add a new secret version with a freshly generated value, roll it out to consumers, then disable the old version.",
      },
    ],
  },
  {
    playbookId: "PB-API-ENUM", name: "Stop automated enumeration", order: 30,
    description: "Sources walked object ids or probed endpoints at machine tempo.",
    triggers: { rules: ["VGL-BHV-001", "VGL-BHV-002", "VGL-BHV-007", "VGL-HTTP-001", "VGL-HTTP-002"], techniques: ["T1595", "T1190"] },
    steps: [
      {
        key: "block-sources", title: "Block the source addresses at the edge", target: "source_ips", owner_role: "admin", verify: "no_activity",
        why: "Immediate relief while the root cause is fixed. Rotating campaigns will move to new addresses, so this alone is not enough.",
        risk: "Shared addresses (NAT, proxies) may also carry legitimate users.",
        rollback: "Delete the deny rule / remove the addresses from the IP set.",
        instructions: "Add the addresses to your WAF / load-balancer deny list for 24–72 hours.",
      },
      {
        key: "rate-limit", title: "Rate-limit the targeted endpoints per client, not only per IP", target: "resources", owner_role: "analyst", verify: "manual",
        why: "Per-IP limits are sidestepped by address rotation; limits per client fingerprint, session or account are not.",
        risk: "Aggressive limits can affect heavy legitimate clients.", rollback: "Relax or remove the limit.",
        instructions: "Add per-client (fingerprint / API key / session) rate limits on the enumerated endpoints and make object ids non-sequential or authorization-checked.",
      },
    ],
  },
  {
    playbookId: "PB-PERMISSION-PROBING", name: "Reduce what a probing identity can do", order: 40,
    description: "An identity mapped its permissions (many denied calls, IAM enumeration).",
    triggers: { rules: ["VGL-BHV-004", "VGL-BHV-006", "VGL-GCP-001", "VGL-AZ-002"], techniques: ["T1087", "T1069", "T1580", "T1526"], stages: ["discovery"] },
    steps: [{
      key: "least-privilege", title: "Confirm the identity's owner and reduce it to least privilege", target: "principals", owner_role: "admin", verify: "manual",
      why: "Permission probing means someone is mapping what this identity can reach; anything it does not need is attack surface.",
      risk: "Removing permissions a workload still needs breaks it.", rollback: "Restore the previous roles/policies (record them before changing).",
      instructions: "Ask the identity's owner what it needs, compare with its current roles, and remove the rest. Watch for new denied calls afterwards.",
    }],
  },
  {
    playbookId: "PB-PUBLIC-EXPOSURE", name: "Remove public exposure", order: 50,
    description: "Resources in the affected accounts are readable by anyone on the internet.",
    triggers: { signals: ["public_exposure"] },
    steps: [{
      key: "remove-public", title: "Remove the public access binding", target: "public_exposure", owner_role: "admin", verify: "public_absent",
      why: "Anyone can read this resource; during an active campaign it is an easy target.",
      risk: "Public content (e.g. a website's assets) stops loading; serve it through a CDN or signed URLs instead.",
      rollback: "Re-add the public binding.",
      instructions: "Confirm the resource is not meant to be public, remove the allUsers / allAuthenticatedUsers binding, then run inventory again so Vigil can verify.",
    }],
  },
  {
    playbookId: "PB-LOGGING-TAMPER", name: "Restore security logging", order: 15,
    description: "Logging or security configuration was changed — attackers do this to hide.",
    triggers: { rules: ["VGL-CFG-002", "VGL-CFG-001"], techniques: ["T1562"], stages: ["defense_evasion"] },
    steps: [{
      key: "restore-logging", title: "Restore and lock logging configuration", target: "resources", owner_role: "admin", verify: "manual",
      why: "Without logs the rest of the response is blind.",
      risk: "Low; restoring logs may increase log volume and cost.", rollback: "Not applicable.",
      instructions: "Re-enable the affected trails / sinks / diagnostic settings, then restrict who can change them (org policy / SCP / deny assignment).",
    }],
  },
];
