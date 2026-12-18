/**
 * SYNTHETIC Okta System Log LogEvents (GET /api/v1/logs shape) — never used on production paths.
 * Documentation IPs (RFC 5737) and example.com identities only.
 */
import { randomUUID } from "node:crypto";
import type { ConnectorScenario } from "./scenarios.js";

export interface OktaEventInput {
  ts: Date;
  eventType: string;
  actor: string;
  actorType?: string;
  ip?: string;
  result?: "SUCCESS" | "FAILURE" | "ALLOW" | "DENY" | "CHALLENGE" | "SKIPPED" | "UNKNOWN";
  reason?: string;
  severity?: "DEBUG" | "INFO" | "WARN" | "ERROR";
  targets?: Array<{ type: string; alternateId: string; displayName?: string }>;
  debug?: Record<string, unknown>;
  country?: string;
}

export function oktaEvent(o: OktaEventInput) {
  return {
    uuid: randomUUID(),
    published: o.ts.toISOString(),
    eventType: o.eventType,
    version: "0",
    severity: o.severity ?? "INFO",
    legacyEventType: null,
    displayMessage: o.eventType.replace(/\./g, " "),
    actor: { id: `00u${randomUUID().replace(/-/g, "").slice(0, 17)}`, type: o.actorType ?? "User", alternateId: o.actor, displayName: o.actor.split("@")[0], detailEntry: null },
    client: {
      userAgent: { rawUserAgent: "Mozilla/5.0 (synthetic)", os: "Mac OS X", browser: "CHROME" },
      zone: "null", device: "Computer", id: null, ipAddress: o.ip ?? null,
      geographicalContext: { city: "Example City", state: null, country: o.country ?? "United States", postalCode: null, geolocation: null },
    },
    outcome: { result: o.result ?? "SUCCESS", reason: o.reason ?? null },
    target: (o.targets ?? []).map((t) => ({ id: `00u${randomUUID().replace(/-/g, "").slice(0, 17)}`, type: t.type, alternateId: t.alternateId, displayName: t.displayName ?? t.alternateId, detailEntry: null })),
    transaction: { type: "WEB", id: randomUUID().replace(/-/g, "").slice(0, 20), detail: {} },
    debugContext: { debugData: { requestId: randomUUID().replace(/-/g, "").slice(0, 24), ...(o.debug ?? {}) } },
    authenticationContext: { authenticationProvider: null, credentialType: null, externalSessionId: `102${randomUUID().replace(/-/g, "").slice(0, 20)}` },
    securityContext: { asNumber: 64500, asOrg: "example transit", isp: "example isp", domain: "example.net", isProxy: false },
    request: { ipChain: o.ip ? [{ ip: o.ip }] : [] },
  };
}

const at = (base: Date, s: number) => new Date(base.getTime() + s * 1000);
const rec = (raw: unknown) => ({ sourceType: "okta_system_log", raw });

export function buildOktaScenarios(base = new Date(Date.now() - 2 * 3600_000)): ConnectorScenario[] {
  const victim = "jane@example.com";
  const attackerIp = "203.0.113.60";
  const fatigue = [
    oktaEvent({ ts: at(base, 0), eventType: "user.session.start", actor: victim, ip: attackerIp, result: "SUCCESS", country: "Exampleland" }),
    ...Array.from({ length: 4 }, (_, i) => oktaEvent({ ts: at(base, 30 + i * 40), eventType: "user.mfa.okta_verify.deny_push", actor: victim, ip: attackerIp, result: "SUCCESS", severity: "WARN", country: "Exampleland" })),
    oktaEvent({ ts: at(base, 240), eventType: "user.authentication.auth_via_mfa", actor: victim, ip: attackerIp, result: "SUCCESS", debug: { factor: "OKTA_VERIFY_PUSH" }, country: "Exampleland" }),
  ];

  const sprayIp = "198.51.100.23";
  const spray = [
    ...Array.from({ length: 12 }, (_, i) => oktaEvent({ ts: at(base, 900 + i * 20), eventType: "user.session.start", actor: `user${i}@example.com`, ip: sprayIp, result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN" })),
    oktaEvent({ ts: at(base, 1200), eventType: "security.threat.detected", actor: "unknown", actorType: "SystemPrincipal", ip: sprayIp, result: "DENY", reason: "Password Spray", severity: "WARN", debug: { threatSuspected: "true" } }),
  ];

  const admin = "contractor@example.com";
  const adminIp = "203.0.113.99";
  const persistence = [
    oktaEvent({ ts: at(base, 1500), eventType: "user.account.privilege.grant", actor: admin, ip: adminIp, targets: [{ type: "User", alternateId: "backdoor@example.com" }], debug: { privilegeGranted: "Super administrator" } }),
    oktaEvent({ ts: at(base, 1530), eventType: "system.api_token.create", actor: admin, ip: adminIp, targets: [{ type: "Token", alternateId: "unknown", displayName: "automation" }] }),
    oktaEvent({ ts: at(base, 1560), eventType: "user.mfa.factor.reset_all", actor: admin, ip: adminIp, targets: [{ type: "User", alternateId: "cfo@example.com" }] }),
    oktaEvent({ ts: at(base, 1590), eventType: "policy.rule.deactivate", actor: admin, ip: adminIp, targets: [{ type: "PolicyRule", alternateId: "unknown", displayName: "Require MFA for admins" }] }),
    oktaEvent({ ts: at(base, 1620), eventType: "system.log_stream.lifecycle.deactivate", actor: admin, ip: adminIp, targets: [{ type: "LogStream", alternateId: "unknown", displayName: "siem-export" }] }),
  ];

  const impersonation = [oktaEvent({ ts: at(base, 2000), eventType: "user.session.impersonation.initiate", actor: "support@example.com", ip: "192.0.2.15", targets: [{ type: "User", alternateId: "ceo@example.com" }] })];

  return [
    { id: "okta-mfa-fatigue", connector: "okta", description: "Okta Verify push rejected 4 times, then accepted from the same foreign IP", records: fatigue.map(rec), expectedRules: ["VGL-OKTA-001", "VGL-OKTA-002"], expectedVerdict: "confirmed" },
    { id: "okta-password-spray", connector: "okta", description: "12 failed sign-ins across users from one IP, then ThreatInsight flags it", records: spray.map(rec), expectedRules: ["VGL-AUTH-001", "VGL-OKTA-003"], expectedVerdict: "likely" },
    { id: "okta-admin-persistence", connector: "okta", description: "Super admin granted, API token created, CFO MFA reset, MFA rule and log stream disabled", records: persistence.map(rec), expectedRules: ["VGL-OKTA-004", "VGL-IAM-001", "VGL-IAM-002", "VGL-OKTA-006", "VGL-CFG-001", "VGL-CFG-002"], expectedVerdict: "confirmed" },
    { id: "okta-impersonation", connector: "okta", description: "Admin impersonation session started on the CEO's account", records: impersonation.map(rec), expectedRules: ["VGL-OKTA-005"], expectedVerdict: "likely" },
  ];
}
