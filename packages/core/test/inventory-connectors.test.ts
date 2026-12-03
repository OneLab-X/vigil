import { describe, it, expect } from "vitest";
import {
  AzureConnector, azureConnectorDefinition, AwsConnector, GcpConnector, AZ_SUB, AZ_TENANT, findAttackPaths,
  GCP_INVENTORY_FIXTURE as G, AWS_INVENTORY_FIXTURE as AW, AZURE_INVENTORY_FIXTURE as AZ, getConnector,
} from "../src/index.js";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const jwt = (claims: Record<string, unknown>) => `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;

describe("GCP collectInventory", () => {
  it("pages Cloud Asset search APIs read-only and expands custom roles", async () => {
    const calls: string[] = [];
    const c = new GcpConnector({ projectId: "example-project", authMode: "adc" } as any);
    (c as any).request = async (method: string, url: string) => {
      calls.push(`${method} ${url}`);
      if (url.includes(":searchAllResources")) return url.includes("pageToken") ? { results: G.resources.slice(4) } : { results: G.resources.slice(0, 4), nextPageToken: "p2" };
      if (url.includes(":searchAllIamPolicies")) return { results: G.policies };
      if (url.startsWith("https://iam.googleapis.com/v1/projects/example-project/roles/logRetention")) return { includedPermissions: G.customRoles["projects/example-project/roles/logRetention"] };
      throw new Error("unexpected " + url);
    };
    const snap = await c.collectInventory();
    expect(calls.every((x) => x.startsWith("GET "))).toBe(true);
    expect(calls.filter((x) => x.includes("searchAllResources"))).toHaveLength(2);
    expect(snap.assets.some((a) => a.key.endsWith("customer-exports"))).toBe(true);
    expect(snap.grants.find((g) => g.via.endsWith("logRetention"))?.capabilities).toEqual(["logging_admin"]);
    expect(findAttackPaths(snap, ["svc-reporting@example-project.iam.gserviceaccount.com"]).some((p) => p.goal === "iam_admin")).toBe(true);
  });
  it("a custom role it cannot read becomes a warning, not a guess", async () => {
    const c = new GcpConnector({ projectId: "example-project", authMode: "adc" } as any);
    (c as any).request = async (_m: string, url: string) => {
      if (url.includes(":searchAllResources")) return { results: G.resources };
      if (url.includes(":searchAllIamPolicies")) return { results: G.policies };
      throw new Error("403 forbidden");
    };
    const snap = await c.collectInventory();
    expect(snap.warnings.join()).toMatch(/could not be read/);
    expect(snap.grants.some((g) => g.via.endsWith("logRetention"))).toBe(false);
  });
});

describe("AWS collectInventory", () => {
  it("follows GetAccountAuthorizationDetails pagination", async () => {
    const sts = { send: async () => ({ Credentials: { AccessKeyId: "ASIAEXAMPLE", SecretAccessKey: "x", SessionToken: "y", Expiration: new Date(Date.now() + 3_600_000) } }) };
    const sent: Array<string | undefined> = [];
    const iam = { send: async (cmd: any) => {
      sent.push(cmd.input.Marker);
      return cmd.input.Marker ? { RoleDetailList: AW.RoleDetailList, Policies: AW.Policies, IsTruncated: false } : { UserDetailList: AW.UserDetailList, GroupDetailList: AW.GroupDetailList, IsTruncated: true, Marker: "m2" };
    } };
    const c = new AwsConnector({ accountId: "111122223333", roleArn: "arn:aws:iam::111122223333:role/vigil-reader", externalId: "0123456789abcdef0123", regions: ["us-east-1"] }, undefined, sts as any, () => iam as any);
    const snap = await c.collectInventory();
    expect(sent).toEqual([undefined, "m2"]);
    expect(findAttackPaths(snap, ["arn:aws:iam::111122223333:user/ci"]).some((p) => p.goal === "iam_admin")).toBe(true);
  });
});

describe("Azure collectInventory", () => {
  it("queries Resource Graph with POST + skipToken, read-only", async () => {
    const bodies: any[] = [];
    const f = (async (input: any, init?: RequestInit) => {
      const u = new URL(String(input));
      if (u.host === "login.microsoftonline.com") return json({ access_token: jwt({ tid: AZ_TENANT, appid: "app", idtyp: "app" }), expires_in: 3600 });
      if (u.pathname.endsWith("/providers/Microsoft.ResourceGraph/resources")) {
        const b = JSON.parse(String(init?.body));
        bodies.push(b);
        if (b.query.startsWith("resources")) return b.options.$skipToken ? json({ data: AZ.resources.slice(2) }) : json({ data: AZ.resources.slice(0, 2), $skipToken: "s2" });
        if (b.query.includes("roleassignments")) return json({ data: AZ.assignments });
        if (b.query.includes("roledefinitions")) return json({ data: AZ.definitions });
      }
      return json({ error: "unexpected" }, 404);
    }) as typeof fetch;
    const cfg = azureConnectorDefinition.configSchema.parse({ tenantId: AZ_TENANT, subscriptionId: AZ.subscriptionId, clientId: "99999999-8888-7777-6666-555555555555", authMode: "client_secret" });
    const c = new AzureConnector(cfg, { clientSecret: "azSecret~0123456789abcdefGHIJ" }, undefined, { production: false, env: {}, fetch: f });
    const snap = await c.collectInventory();
    expect(bodies).toHaveLength(4);
    expect(bodies.every((b) => b.subscriptions[0] === AZ.subscriptionId)).toBe(true);
    expect(findAttackPaths(snap, ["11111111-1111-1111-1111-111111111111"]).some((p) => p.goal === "iam_admin")).toBe(true);
    void AZ_SUB;
  });
});

describe("definitions", () => {
  it("cloud connectors advertise inventory roles", () => {
    for (const id of ["gcp", "aws", "azure"]) expect(getConnector(id)?.inventory?.roles).toBeTruthy();
    expect(getConnector("datadog")?.inventory).toBeUndefined();
  });
});
