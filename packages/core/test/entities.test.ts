import { describe, it, expect } from "vitest";
import {
  templatePath, fingerprintUserAgent, normalizeUserAgent, canonicalIp, networkInfo, RangeIpIntel, parseIpToAsnTsv,
  extractEntities, normalizePrincipal, credentialRef, prevalence, normalizeCloudTrail, normalizeGcpEntry, buildScenarios,
  buildConnectorScenarios, normalizeScenario, type CanonicalEvent,
} from "../src/index.js";

describe("templatePath", () => {
  it.each([
    ["/api/users/8812/orders/3f2a9c1e", "/api/users/{int}/orders/{hex}"],
    ["/api/users/8813/orders/3f2a9c1f", "/api/users/{int}/orders/{hex}"],
    ["/v1/items/550e8400-e29b-41d4-a716-446655440000", "/v1/items/{uuid}"],
    ["/reports/2026-12-03/summary", "/reports/{date}/summary"],
    ["/users/alice@example.com/profile", "/users/{email}/profile"],
    ["/users/alice%40example.com", "/users/{email}"],
    ["/files/aGVsbG8td29ybGQtdGhpcy1pcy1hLXRva2VuMTIz", "/files/{token}"],
    ["/api/v2/health", "/api/v2/health"],
    ["/blog/how-to-configure-load-balancers-properly", "/blog/how-to-configure-load-balancers-properly"],
    ["/admin/", "/admin/"],
    ["/", "/"],
    ["", null],
    ["/search?q=secret&page=2", "/search"],
    ["/a#frag", "/a"],
    ["https://example.com/api/users/1", "/api/users/{int}"],
    ["https://example.com", "/"],
    ["api/users/42", "/api/users/{int}"],
    ["//double//slashes/7", "/double/slashes/{int}"],
    ["/deadbeef", "/deadbeef"], // all-letter hex word stays readable
    ["/commit/deadbeef12", "/commit/{hex}"],
    ["/order/-5", "/order/{int}"],
    ["/bad/%E0%A4%A", "/bad/%E0%A4%A"],
    ["/CaseSensitive/Path", "/CaseSensitive/Path"],
    ["/.env", "/.env"],
    ["/wp-admin/admin-ajax.php", "/wp-admin/admin-ajax.php"],
  ])("%s → %s", (input, expected) => expect(templatePath(input)).toBe(expected));

  it("caps segment count and length", () => {
    const deep = "/" + Array.from({ length: 40 }, (_, i) => `s${i}`).join("/");
    expect(templatePath(deep)!.endsWith("/{…}")).toBe(true);
    expect(templatePath("/" + "a".repeat(1000))!.length).toBeLessThanOrEqual(304);
  });
  it("is deterministic and groups enumeration", () => {
    const tpls = new Set(Array.from({ length: 500 }, (_, i) => templatePath(`/api/accounts/${1000 + i}/keys`)));
    expect([...tpls]).toEqual(["/api/accounts/{int}/keys"]);
  });
});

describe("fingerprintUserAgent", () => {
  const chrome120a = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.109 Safari/537.36";
  const chrome120b = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.216 Safari/537.36";
  const chrome121 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.6167.85 Safari/537.36";
  it("same major build family → same fp; different major → different fp", () => {
    expect(fingerprintUserAgent(chrome120a).fp).toBe(fingerprintUserAgent(chrome120b).fp);
    expect(fingerprintUserAgent(chrome120a).fp).not.toBe(fingerprintUserAgent(chrome121).fp);
  });
  it.each([
    [chrome120a, "browser", "chrome"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15", "browser", "safari"],
    ["Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "browser", "firefox"],
    ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36", "headless", "HeadlessChrome"],
    ["curl/8.4.0", "cli", "curl"],
    ["Wget/1.21.4", "cli", "wget"],
    ["aws-cli/2.15.0 Python/3.11.6 Linux/6.5 exe/x86_64", "cli", "aws-cli"],
    ["Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux", "sdk", "boto3"],
    ["aws-sdk-go/1.50.0 (go1.21; linux; amd64)", "sdk", "aws-sdk"],
    ["python-requests/2.31.0", "script", "python-requests"],
    ["Go-http-client/1.1", "script", "go-http"],
    ["axios/1.6.2", "script", "axios"],
    ["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "ai_agent_declared", "GPTBot"],
    ["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "ai_agent_declared", "ClaudeBot"],
    ["Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "bot", "Googlebot"],
    ["Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", "bot", "Nuclei"],
    ["sqlmap/1.7.11#stable (https://sqlmap.org)", "bot", "sqlmap"],
    ["SomethingCustom/3.2", "other", null],
  ])("%s → %s", (ua, cls, family) => {
    const r = fingerprintUserAgent(ua);
    expect(r.class).toBe(cls);
    expect(r.family).toBe(family);
    expect(r.fp).toMatch(/^[0-9a-f]{16}$/);
  });
  it("empty / dash", () => {
    expect(fingerprintUserAgent(null).class).toBe("empty");
    expect(fingerprintUserAgent("-").class).toBe("empty");
  });
  it("never infers AI from a plain script UA", () => {
    expect(fingerprintUserAgent("python-httpx/0.27.0").class).not.toBe("ai_agent_declared");
  });
  it("normalizes versions", () => expect(normalizeUserAgent("Foo/1.2.3  Bar/10.0")).toBe("foo/1 bar/10"));
});

describe("network enrichment", () => {
  it.each([
    ["8.8.8.8", "8.8.8.8", "public", "8.8.8.0/24"],
    ["10.0.0.1", "10.0.0.1", "private", "10.0.0.0/24"],
    ["172.20.1.1", "172.20.1.1", "private", "172.20.1.0/24"],
    ["192.168.1.9", "192.168.1.9", "private", "192.168.1.0/24"],
    ["127.0.0.1", "127.0.0.1", "loopback", "127.0.0.0/24"],
    ["100.72.3.4", "100.72.3.4", "cgnat", "100.72.3.0/24"],
    ["203.0.113.7", "203.0.113.7", "documentation", "203.0.113.0/24"],
    ["169.254.169.254", "169.254.169.254", "link_local", "169.254.169.0/24"],
    ["2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", "documentation", "2001:db8::/48"],
    ["2606:4700:4700::1111", "2606:4700:4700::1111", "public", "2606:4700:4700::/48"],
    ["::1", "::1", "loopback", "::/48"],
    ["fd12:3456::1", "fd12:3456::1", "private", "fd12:3456::/48"],
    ["::ffff:8.8.4.4", "8.8.4.4", "public", "8.8.4.0/24"],
    ["[2001:db8::5]", "2001:db8::5", "documentation", "2001:db8::/48"],
  ])("%s", (raw, canon, cls, block) => {
    const n = networkInfo(raw)!;
    expect(n.ip).toBe(canon);
    expect(n.class).toBe(cls);
    expect(n.netblock).toBe(block);
    expect(n.intel).toBeNull();
  });
  it("rejects non-IPs", () => {
    for (const x of ["ec2.amazonaws.com", "010.0.0.1", "999.1.1.1", "", null, "1.2.3"]) expect(canonicalIp(x as any)).toBeNull();
  });
  const tsv = [
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET",
    "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
    "9.0.0.0\t9.0.0.255\t0\tNone\tNot routed",
    "2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARENET",
    "garbage line",
  ].join("\n");
  const intel = new RangeIpIntel("test", parseIpToAsnTsv(tsv));
  it("range lookup (v4 + v6), skips AS0 and garbage", () => {
    expect(intel.size).toBe(3);
    expect(intel.lookup("8.8.8.8")).toEqual({ asn: 15169, org: "GOOGLE", country: "US" });
    expect(intel.lookup("1.0.0.1")?.asn).toBe(13335);
    expect(intel.lookup("2606:4700:4700::1111")?.asn).toBe(13335);
    expect(intel.lookup("9.0.0.1")).toBeNull();
    expect(intel.lookup("8.8.9.1")).toBeNull();
  });
  it("intel only applied to public addresses, with provenance", () => {
    expect(networkInfo("8.8.8.8", intel)).toMatchObject({ intel: { asn: 15169 }, intelSource: "test" });
    expect(networkInfo("10.0.0.1", intel)!.intel).toBeNull();
  });
});

describe("credentialRef", () => {
  it("hashes ids, keeps a 4-char hint, never returns the id", () => {
    const r = credentialRef("aws_access_key", "AKIAABCDEFGHIJKLMNOP")!;
    expect(r.id_hash).toMatch(/^[0-9a-f]{32}$/);
    expect(r.hint).toBe("MNOP");
    expect(JSON.stringify(r)).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(credentialRef("aws_access_key", "")).toBeNull();
    expect(credentialRef("a", "X")!.id_hash).not.toBe(credentialRef("b", "X")!.id_hash);
  });
});

describe("extractEntities", () => {
  const base: CanonicalEvent = {
    cloudProvider: "gcp", projectOrAccountReference: "example-project", region: null, sourceType: "gcp_gae_app", sourceName: null,
    eventTimestamp: new Date().toISOString(), resourceType: "gae_app", resourceId: "apps/example", serviceName: null, severity: null,
    principal: null, sourceIp: "203.0.113.10", destinationIp: null, action: null, status: "failure", httpStatus: 404, httpMethod: "get",
    urlPath: "/api/users/42?token=x", userAgent: "python-requests/2.31.0", traceId: null, requestId: null, normalizedEventType: "http.request",
    categories: [], providerEventId: null, normalized: {},
  };
  it("HTTP event", () => {
    const e = extractEntities(base);
    const by = (t: string) => e.filter((x) => x.type === t);
    expect(by("ip")).toEqual([expect.objectContaining({ value: "203.0.113.10", role: "actor" })]);
    expect(by("netblock")[0]).toMatchObject({ value: "203.0.113.0/24", link: false });
    expect(by("ip")[0]!.attributes).toMatchObject({ netblock: "203.0.113.0/24", asn: null });
    expect(by("path_template")[0]).toMatchObject({ value: "/api/users/{int}", role: "target", attributes: { last_method: "GET" } });
    expect(by("user_agent_fp")[0]!.attributes!.ua_class).toBe("script");
    expect(by("account")[0]).toMatchObject({ value: "gcp:example-project", link: false });
    expect(by("asn")).toEqual([]); // no dataset → no ASN, never guessed
    expect(JSON.stringify(e)).not.toContain("token=x");
  });
  it("private source IP yields ip but no netblock", () => {
    const e = extractEntities({ ...base, sourceIp: "10.1.2.3" });
    expect(e.some((x) => x.type === "ip")).toBe(true);
    expect(e.some((x) => x.type === "netblock")).toBe(false);
  });
  it("principal normalization", () => {
    expect(normalizePrincipal("Alice@Example.COM")).toBe("alice@example.com");
    expect(normalizePrincipal("serviceAccount:Bot@proj.iam.gserviceaccount.com")).toBe("bot@proj.iam.gserviceaccount.com");
    expect(normalizePrincipal("arn:aws:iam::123456789012:user/Alice")).toBe("arn:aws:iam::123456789012:user/Alice");
    expect(normalizePrincipal("  ")).toBeNull();
  });
  it("empty event yields nothing", () => {
    expect(extractEntities({ ...base, sourceIp: null, urlPath: null, userAgent: "-", resourceId: null, projectOrAccountReference: null })).toEqual([]);
  });
  it("CloudTrail access key → hashed access_key entity; raw id absent everywhere", () => {
    const ev = normalizeCloudTrail({
      eventTime: new Date().toISOString(), eventSource: "s3.amazonaws.com", eventName: "ListBuckets", sourceIPAddress: "198.51.100.4",
      userAgent: "aws-cli/2.15.0", recipientAccountId: "123456789012",
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::123456789012:user/ci", accessKeyId: "AKIAABCDEFGHIJKLMNOP" },
    });
    const e = extractEntities(ev);
    const key = e.find((x) => x.type === "access_key")!;
    expect(key.value).toMatch(/^aws_access_key:[0-9a-f]{32}$/);
    expect(key.attributes!.hint).toBe("MNOP");
    expect(JSON.stringify({ ev, e })).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(e.find((x) => x.type === "principal")!.value).toBe("arn:aws:iam::123456789012:user/ci");
  });
  it("ASIA session keys are typed separately", () => {
    const ev = normalizeCloudTrail({ eventTime: new Date().toISOString(), userIdentity: { accessKeyId: "ASIAABCDEFGHIJKLMNOP" } });
    expect((ev.normalized as any).credential.kind).toBe("aws_session_key");
  });
  it("is deterministic and de-duplicated", () => {
    expect(extractEntities(base)).toEqual(extractEntities(base));
    const e = extractEntities(base);
    expect(new Set(e.map((x) => `${x.type}|${x.value}|${x.role}`)).size).toBe(e.length);
  });
  it("every existing fixture scenario extracts without throwing", () => {
    const evs: CanonicalEvent[] = [];
    for (const s of buildScenarios(new Date())) {
      evs.push(...(s.gcp ?? []).map((g) => normalizeGcpEntry(g, { projectId: "example-project", sourceType: "gcp_gae_app" })));
      evs.push(...(s.aws ?? []).map((r) => normalizeCloudTrail(r)));
    }
    for (const s of buildConnectorScenarios(new Date())) evs.push(...normalizeScenario(s));
    expect(evs.length).toBeGreaterThan(10);
    let total = 0;
    for (const ev of evs) total += extractEntities(ev).length;
    expect(total).toBeGreaterThan(evs.length);
  });
});

describe("prevalence", () => {
  it("cold below minimum actors", () => expect(prevalence(3, 5)).toMatchObject({ ratio: null, state: "cold" }));
  it("ratio when warm", () => expect(prevalence(30, 100)).toMatchObject({ ratio: 0.3, state: "ok" }));
});
