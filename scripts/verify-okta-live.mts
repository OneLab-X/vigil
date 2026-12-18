/**
 * LIVE verification against a real Okta org (read-only System Log API only). Requires a running API + worker.
 * Usage (OAuth service app, recommended):
 *   OKTA_ORG_URL=https://acme.okta.com OKTA_CLIENT_ID=0oa… OKTA_PRIVATE_KEY_FILE=./vigil-okta.pem [OKTA_KEY_ID=…] \
 *   node --experimental-strip-types scripts/verify-okta-live.mts [hours]
 * Or with an API token created by a Read-only Administrator:
 *   OKTA_ORG_URL=https://acme.okta.com OKTA_API_TOKEN=… node --experimental-strip-types scripts/verify-okta-live.mts [hours]
 * Secrets are read from the environment / key file and never printed.
 */
import { readFileSync } from "node:fs";
import { verifyLive } from "./lib/verify-connector-live.mts";

const [hours = "6"] = process.argv.slice(2);
const env = process.env;
const orgUrl = env.OKTA_ORG_URL;
if (!orgUrl || !(env.OKTA_API_TOKEN || (env.OKTA_CLIENT_ID && env.OKTA_PRIVATE_KEY_FILE))) {
  console.error("set OKTA_ORG_URL and either OKTA_CLIENT_ID + OKTA_PRIVATE_KEY_FILE or OKTA_API_TOKEN");
  process.exit(2);
}
const oauth = !env.OKTA_API_TOKEN;
const host = new URL(orgUrl).hostname;

await verifyLive({
  provider: "okta",
  displayName: `Okta ${host}`,
  accountRef: host,
  config: oauth
    ? { orgUrl, authMode: "oauth_service_app", clientId: env.OKTA_CLIENT_ID, ...(env.OKTA_KEY_ID ? { keyId: env.OKTA_KEY_ID } : {}) }
    : { orgUrl, authMode: "api_token" },
  credentials: oauth ? { privateKey: readFileSync(env.OKTA_PRIVATE_KEY_FILE!, "utf8") } : { apiToken: env.OKTA_API_TOKEN },
  pick: (s) => s.available,
  hours: Number(hours),
});
