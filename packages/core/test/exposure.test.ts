import { describe, it, expect } from "vitest";
import {
  gcpSnapshot, awsSnapshot, azureSnapshot, findAttackPaths, overlayCampaign, principalKeysForEntity, gcpRoleCapabilities, awsActionsCapabilities, awsActionMatches,
  azureRoleCapabilities, hopStage, GCP_INVENTORY_FIXTURE as G, AWS_INVENTORY_FIXTURE as AW, AZURE_INVENTORY_FIXTURE as AZ,
} from "../src/index.js";

const SVC = "svc-reporting@example-project.iam.gserviceaccount.com", DEP = "deployer@example-project.iam.gserviceaccount.com";

describe("classification", () => {
  it("GCP roles and custom permissions", () => {
    expect(gcpRoleCapabilities("roles/secretmanager.secretAccessor").caps).toEqual(["secret_read"]);
    expect(gcpRoleCapabilities("roles/owner").caps).toContain("iam_admin");
    expect(gcpRoleCapabilities("roles/editor").caps).not.toContain("secret_read");
    expect(gcpRoleCapabilities("roles/pubsub.editor")).toEqual({ caps: [], known: false });
    expect(gcpRoleCapabilities("projects/p/roles/x", ["iam.serviceAccounts.getAccessToken", "storage.objects.get"]).caps.sort()).toEqual(["impersonate", "read_data"]);
  });
  it("AWS action globs", () => {
    expect(awsActionMatches("s3:Get*", "s3:GetObject")).toBe(true);
    expect(awsActionMatches("s3:Get*", "s3:PutObject")).toBe(false);
    expect(awsActionsCapabilities(["*"]).length).toBe(10);
    expect(awsActionsCapabilities(["iam:Put*Policy"])).toEqual(["iam_admin"]);
    expect(awsActionsCapabilities(["s3:List*"])).toEqual([]);
  });
  it("Azure role names and actions", () => {
    expect(azureRoleCapabilities("Key Vault Secrets User").caps).toEqual(["secret_read"]);
    expect(azureRoleCapabilities("Custom", ["Microsoft.Authorization/roleAssignments/write"]).caps).toEqual(["iam_admin"]);
    expect(azureRoleCapabilities("Reader").known).toBe(false);
  });
});

describe("GCP snapshot + paths", () => {
  const snap = gcpSnapshot("example-project", G.resources, G.policies, G.customRoles);
  it("assets, grants, trusts, public exposure, warnings", () => {
    expect(snap.assets.find((a) => a.key === "projects/123456789012")?.kind).toBe("account");
    expect(snap.assets.find((a) => a.key.endsWith("db-admin-password"))?.attributes?.crown_jewel).toBe(true);
    expect(snap.trusts).toContainEqual({ from: SVC, to: DEP, via: "roles/iam.serviceAccountTokenCreator", uncertain: false });
    expect(snap.exposures).toEqual([{ asset: "//storage.googleapis.com/public-assets", kind: "public", detail: "roles/storage.objectViewer granted to allUsers" }]);
    expect(snap.grants.find((g) => g.via === "roles/storage.objectViewer" && g.principal === "data-team@example.com")?.uncertain).toBe(true); // condition
    expect(snap.grants.find((g) => g.via === "projects/example-project/roles/logRetention")?.capabilities).toEqual(["logging_admin"]);
    expect(snap.warnings.join()).toMatch(/legacyBucketReader/);
  });
  it("reporting SA → secret directly, and → deployer → project owner", () => {
    const paths = findAttackPaths(snap, [SVC]);
    const secret = paths.find((p) => p.target.key.endsWith("db-admin-password") && p.goal === "secret_read")!;
    expect(secret.hops).toHaveLength(1);
    const takeover = paths.find((p) => p.target.key === "projects/123456789012" && p.goal === "iam_admin")!;
    expect(takeover.hops.map((h) => h.edge)).toEqual(["impersonate", "grant"]);
    expect(takeover.uncertain).toBe(false);
    expect(paths[0]!.goal).toBe("iam_admin"); // most severe certain path ranks first
    expect(paths.some((p) => p.target.key.endsWith("api-signing-key"))).toBe(true); // via owner
  });
  it("campaign overlay: secret read already observed → next is impersonation (privilege escalation) with a control", () => {
    const ov = overlayCampaign(findAttackPaths(snap, [SVC]), { principals: new Set([SVC]), assets: new Set(), capabilities: new Set(["secret_read"]) }, "gcp");
    const secret = ov.find((p) => p.target.key.endsWith("db-admin-password") && p.goal === "secret_read")!;
    expect(secret.next).toBeNull();
    const takeover = ov.find((p) => p.goal === "iam_admin" && p.target.key === "projects/123456789012")!;
    expect(takeover.next).toMatchObject({ hopIndex: 0, stage: "privilege_escalation", control: { title: "Block impersonation" } });
    expect(takeover.next!.control.action).toContain("roles/iam.serviceAccountTokenCreator");
  });
  it("a crown-jewel bucket is a data target, never a secret", () => {
    const paths = findAttackPaths(snap, [SVC]).filter((p) => p.target.key.endsWith("customer-exports"));
    expect(paths.length).toBeGreaterThan(0);
    expect(paths.every((p) => p.goal === "read_data" || p.goal === "write_data")).toBe(true);
  });
  it("unknown start / depth limit", () => {
    expect(findAttackPaths(snap, ["nobody@example.com"])).toEqual([]);
    expect(findAttackPaths(snap, [SVC], { maxDepth: 1 }).every((p) => p.hops.length === 1)).toBe(true);
  });
});

describe("AWS snapshot + paths", () => {
  const snap = awsSnapshot("111122223333", AW);
  it("ci user assumes deploy-admin → account admin (certain)", () => {
    const p = findAttackPaths(snap, ["arn:aws:iam::111122223333:user/ci"]).find((x) => x.goal === "iam_admin" && x.target.key === "aws:111122223333")!;
    expect(p.hops.map((h) => h.edge)).toEqual(["impersonate", "grant"]);
    expect(p.uncertain).toBe(false);
  });
  it("group-inherited secret access; deny and condition make grants uncertain", () => {
    const ci = findAttackPaths(snap, ["arn:aws:iam::111122223333:user/ci"]);
    expect(ci.some((p) => p.hops[0]!.edge === "member_of" && p.goal === "secret_read")).toBe(true);
    expect(snap.grants.find((g) => g.principal.endsWith("user/analyst"))?.uncertain).toBe(true);
    expect(snap.grants.find((g) => g.principal.endsWith("role/app-runtime"))?.uncertain).toBe(true);
  });
  it("account-root trust is uncertain and only usable with sts:AssumeRole on the account", () => {
    expect(snap.trusts.find((t) => t.to.endsWith("role/app-runtime"))).toMatchObject({ from: "aws:111122223333", uncertain: true });
  });
  it("assumed-role session ARNs map to the role", () => {
    expect(principalKeysForEntity("arn:aws:sts::111122223333:assumed-role/deploy-admin/sess")).toContain("arn:aws:iam::111122223333:role/deploy-admin");
  });
});

describe("Azure snapshot + paths", () => {
  const snap = azureSnapshot(AZ.subscriptionId, AZ.resources, AZ.assignments, AZ.definitions);
  it("user → managed identity (operator) → subscription owner", () => {
    const p = findAttackPaths(snap, ["11111111-1111-1111-1111-111111111111"]).find((x) => x.goal === "iam_admin")!;
    expect(p.hops.map((h) => h.edge)).toEqual(["impersonate", "grant"]);
    expect(p.hops[0]!.to).toBe("33333333-3333-3333-3333-333333333333");
  });
  it("crown-jewel key vault reachable by its secrets user", () => {
    expect(findAttackPaths(snap, ["22222222-2222-2222-2222-222222222222"]).map((p) => p.goal)).toEqual(["secret_read"]);
  });
});

describe("stages", () => {
  it("maps hops to stages", () => {
    expect(hopStage({ edge: "grant", from: "a", to: "b", capability: "read_data", via: "", uncertain: false })).toBe("collection");
    expect(hopStage({ edge: "create_credentials", from: "a", to: "b", via: "", uncertain: false })).toBe("persistence");
  });
});
