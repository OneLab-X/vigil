import { createHash } from "node:crypto";

/**
 * User-agent fingerprint: a stable hash of the UA with minor/patch versions removed, so the same client build
 * family hashes the same across many IPs (a rotation tell) while different clients stay distinct.
 *
 * `class` is a coarse, *declared* client type. `ai_agent_declared` is set only when the client names itself as an
 * AI agent / AI crawler in its UA. Vigil never infers that traffic is AI-driven from the UA otherwise — automation is
 * judged from behaviour (Phase 2), not from claims in a header the client controls.
 */
export type UaClass = "browser" | "headless" | "cli" | "script" | "sdk" | "bot" | "ai_agent_declared" | "empty" | "other";

export interface UaFingerprint { fp: string; class: UaClass; family: string | null; normalized: string }

/** Versioned so stored classifications can be re-derived when lists change. */
export const UA_LIST_VERSION = 1;

const AI_AGENTS: Array<[RegExp, string]> = [
  [/\bGPTBot\b/i, "GPTBot"], [/\bChatGPT-User\b/i, "ChatGPT-User"], [/\bOAI-SearchBot\b/i, "OAI-SearchBot"],
  [/\bClaudeBot\b/i, "ClaudeBot"], [/\bClaude-User\b/i, "Claude-User"], [/\bClaude-SearchBot\b/i, "Claude-SearchBot"], [/\banthropic-ai\b/i, "anthropic-ai"],
  [/\bPerplexityBot\b/i, "PerplexityBot"], [/\bPerplexity-User\b/i, "Perplexity-User"], [/\bMistralAI-User\b/i, "MistralAI-User"],
  [/\bGoogle-CloudVertexBot\b/i, "Google-CloudVertexBot"], [/\bMeta-ExternalAgent\b/i, "Meta-ExternalAgent"], [/\bBytespider\b/i, "Bytespider"],
  [/\bcohere-ai\b/i, "cohere-ai"], [/\bDuckAssistBot\b/i, "DuckAssistBot"],
];
const BOTS: Array<[RegExp, string]> = [
  [/\bGooglebot\b/i, "Googlebot"], [/\bbingbot\b/i, "bingbot"], [/\bCCBot\b/i, "CCBot"], [/\bAhrefsBot\b/i, "AhrefsBot"], [/\bSemrushBot\b/i, "SemrushBot"],
  [/\bYandexBot\b/i, "YandexBot"], [/\bBaiduspider\b/i, "Baiduspider"], [/\bDuckDuckBot\b/i, "DuckDuckBot"], [/\bApplebot\b/i, "Applebot"],
  [/\bUptimeRobot\b/i, "UptimeRobot"], [/\bPingdom/i, "Pingdom"], [/\bGoogleHC\b/i, "GoogleHC"], [/\bELB-HealthChecker\b/i, "ELB-HealthChecker"],
  [/\bkube-probe\b/i, "kube-probe"], [/\bmasscan\b/i, "masscan"], [/\bzgrab\b/i, "zgrab"], [/\bNuclei\b/i, "Nuclei"], [/\bsqlmap\b/i, "sqlmap"],
  [/\bNmap\b/i, "Nmap"], [/\bNikto\b/i, "Nikto"], [/\bgobuster\b/i, "gobuster"], [/\bffuf\b/i, "ffuf"], [/\bdirbuster\b/i, "DirBuster"],
  [/\b(?:bot|crawler|spider)\b/i, "generic-bot"],
];
const HEADLESS: Array<[RegExp, string]> = [
  [/\bHeadlessChrome\b/i, "HeadlessChrome"], [/\bPhantomJS\b/i, "PhantomJS"], [/\bPuppeteer\b/i, "Puppeteer"], [/\bPlaywright\b/i, "Playwright"], [/\bSelenium\b/i, "Selenium"],
];
const CLI: Array<[RegExp, string]> = [
  [/^curl\//i, "curl"], [/^Wget\//i, "wget"], [/^HTTPie\//i, "httpie"], [/WindowsPowerShell|PowerShell\//i, "powershell"],
  [/\baws-cli\//i, "aws-cli"], [/\bgoogle-cloud-sdk\b|\bgcloud\//i, "gcloud"], [/\bazure-cli\//i, "azure-cli"], [/\bkubectl\//i, "kubectl"], [/\bTerraform\//i, "terraform"],
];
const SDK: Array<[RegExp, string]> = [
  [/\baws-sdk-[a-z]+\//i, "aws-sdk"], [/\bBoto3\//i, "boto3"], [/\bBotocore\//i, "botocore"], [/\bgoogle-api-[a-z-]+-client\//i, "google-api-client"],
  [/\bgl-[a-z]+\/|\bgccl\//i, "google-cloud-client"], [/\bazsdk-[a-z]+\//i, "azure-sdk"], [/\bazure-sdk/i, "azure-sdk"],
];
const SCRIPT: Array<[RegExp, string]> = [
  [/^python-requests\//i, "python-requests"], [/^Python-urllib\//i, "python-urllib"], [/^python-httpx\//i, "httpx"], [/\baiohttp\//i, "aiohttp"],
  [/^Go-http-client\//i, "go-http"], [/^okhttp\//i, "okhttp"], [/^axios\//i, "axios"], [/^node-fetch\b/i, "node-fetch"], [/^undici\b/i, "undici"], [/^node\b/i, "node"],
  [/^Java\//i, "java"], [/^Apache-HttpClient\//i, "apache-httpclient"], [/^libwww-perl\//i, "libwww-perl"], [/^Ruby\b/i, "ruby"], [/\bScrapy\//i, "scrapy"],
  [/^Dart\//i, "dart"], [/^RestSharp\//i, "restsharp"], [/^PostmanRuntime\//i, "postman"], [/^insomnia\//i, "insomnia"],
];
const BROWSER: Array<[RegExp, string]> = [
  [/\bEdg(?:e|A|iOS)?\//, "edge"], [/\bOPR\//, "opera"], [/\bFirefox\//, "firefox"], [/\bCriOS\/|\bChrome\//, "chrome"], [/\bVersion\/[\d.]+.*\bSafari\//, "safari"],
];

const first = (list: Array<[RegExp, string]>, ua: string) => list.find(([re]) => re.test(ua))?.[1] ?? null;

/** Lowercase, drop minor/patch versions (name/1.2.3 → name/1), collapse whitespace. */
export function normalizeUserAgent(ua: string): string {
  return ua.trim().toLowerCase()
    .replace(/(\/v?)(\d+)(?:[._]\d+)+/g, "$1$2")
    .replace(/\b(\d+)(?:[._]\d+){1,}\b/g, "$1")
    .replace(/\s+/g, " ")
    .slice(0, 512);
}

export function fingerprintUserAgent(ua: string | null | undefined): UaFingerprint {
  const raw = typeof ua === "string" ? ua.trim() : "";
  if (!raw || raw === "-") return { fp: "empty", class: "empty", family: null, normalized: "" };
  const normalized = normalizeUserAgent(raw);
  const fp = createHash("sha256").update(normalized).digest("hex").slice(0, 16);
  let family: string | null;
  let cls: UaClass;
  if ((family = first(AI_AGENTS, raw))) cls = "ai_agent_declared";
  else if ((family = first(HEADLESS, raw))) cls = "headless";
  else if ((family = first(CLI, raw))) cls = "cli";
  else if ((family = first(SDK, raw))) cls = "sdk";
  else if ((family = first(SCRIPT, raw))) cls = "script";
  else if ((family = first(BOTS, raw))) cls = "bot";
  else if (/^Mozilla\/5\.0/.test(raw) && (family = first(BROWSER, raw))) cls = "browser";
  else { family = null; cls = "other"; }
  return { fp, class: cls, family, normalized };
}
