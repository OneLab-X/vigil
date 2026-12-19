// Content for the six "How it works" videos. Copy mirrors site/src/pages/index.astro `steps`.
// Stage coordinates are in a 868x680 box; `t` = start of each phase in seconds.
export const DURATION = 20;
const T = { a: 1.2, b: 5.8, c: 10.4, d: 15.0 };

const svg = (inner) => `<svg width="868" height="680" viewBox="0 0 868 680" style="position:absolute;left:0;top:0" fill="none">${inner}</svg>`;
const path = (id, d, stroke = "#818cf8", w = 3, extra = "") => `<path id="${id}" d="${d}" pathLength="1" stroke-dasharray="1 1.2" stroke-dashoffset="1.1" stroke="${stroke}" stroke-width="${w}" stroke-linecap="round" ${extra}/>`;
const box = (id, x, y, w, h, inner = "", cls = "card") => `<div id="${id}" class="${cls}" style="left:${x}px;top:${y}px;width:${w}px;height:${h}px">${inner}</div>`;
const at = (x, y, inner, style = "") => `<div style="position:absolute;left:${x}px;top:${y}px;${style}">${inner}</div>`;

// ---------- 01 Collect ----------
const sources = [
  ["Google Cloud", "google-cloud"], ["AWS", "aws"], ["Azure", "azure"],
  ["Okta", "okta"], ["Datadog", "datadog"], ["New Relic", "new-relic"],
];
const fields = [["time", "10:42:07Z"], ["actor", "svc-deploy"], ["action", "CreateAccessKey"], ["resource", "project/prod"], ["source_ip", "203.0.113.24"], ["source", "google-cloud"]];
const collect = {
  slug: "collect", title: "Collect",
  lede: "Read-only, keyless connectors pull audit logs into one normalized schema.",
  captions: [
    "Read-only connectors pull audit logs from your clouds and log platforms.",
    "Every record is mapped to one schema: who did what, where, from which IP.",
    "The original record is stored write-once and hash-verified.",
    "Pick a source and test the connection. Over-privileged credentials get flagged.",
  ],
  shot: "11-add-connection",
  stage:
    svg(sources.map((_, i) => path(`l${i}`, `M250 ${50 + i * 108} C 340 ${50 + i * 108}, 340 260, 420 260`, "#4f46e5")).join("")) +
    sources.map(([n, s], i) => box(`s${i}`, 0, 6 + i * 108, 250, 88,
      `<img src="assets/logos/${s}.svg" width="44" height="44" style="position:absolute;left:18px;top:22px"/><span style="position:absolute;left:76px;top:0;line-height:88px;font-size:24px;font-weight:600">${n}</span>`)).join("") +
    box("ncard", 420, 40, 448, 440,
      `<div class="lbl" style="position:absolute;left:24px;top:20px">One normalized event</div>` +
      fields.map(([k, v], i) => `<div id="nr${i}" style="position:absolute;left:24px;top:${72 + i * 56}px;width:400px;height:44px;font:500 22px/44px 'JetBrains Mono',monospace"><span style="color:#9aa3b5;display:inline-block;width:150px">${k}</span><span>${v}</span></div>`).join("")) +
    `<div id="p1" class="pill green" style="left:420px;top:514px"><span>✓</span>Read-only · no keys stored</div>` +
    `<div id="p2" class="pill accent" style="left:420px;top:582px"><span>#</span>Raw record kept, hash-verified</div>`,
  js: `for (let i = 0; i < 6; i++) { pop("#s" + i, T.a + i * 0.3); draw("#l" + i, T.a + 0.25 + i * 0.3, 0.7); }
show("#ncard", T.b, 0.5);
for (let i = 0; i < 6; i++) show("#nr" + i, T.b + 0.5 + i * 0.6, 0.35, 8);
show("#p1", T.c + 0.3, 0.4); show("#p2", T.c + 1.9, 0.4);`,
};

// ---------- 02 Detect ----------
const events = ["10:41:58  GetCallerIdentity", "10:42:01  ListBuckets", "10:42:03  ListSecrets", "10:42:04  GetSecretValue", "10:42:07  CreateAccessKey", "10:42:09  AttachPolicy", "10:42:12  DescribeInstances", "10:42:15  ListUsers"];
const detect = {
  slug: "detect", title: "Detect",
  lede: "Deterministic, versioned rules mapped to MITRE. No LLM decides what is suspicious.",
  captions: [
    "Normalized events stream through deterministic detection rules.",
    "Rules are versioned and mapped to MITRE ATT&CK, including behavioural ones.",
    "A match becomes a finding that links back to its exact events.",
    "Every rule shows its severity, MITRE techniques and version.",
  ],
  shot: "12-detection-rules",
  stage:
    events.map((e, i) => `<div id="e${i}" class="row" style="left:0;top:${8 + i * 64}px;width:470px">${e}</div>`).join("") +
    svg(path("lk1", "M470 354 L 500 354", "#fbbf24") + path("lk2", "M684 300 L 684 340", "#818cf8")) +
    box("rule", 500, 0, 368, 300,
      `<div class="lbl" style="position:absolute;left:22px;top:18px">RULE · v3</div>` +
      `<div style="position:absolute;left:22px;top:52px;font-size:28px;font-weight:700">priv-escalation</div>` +
      `<div class="pill red" style="left:22px;top:104px;height:44px;font-size:22px">T1098 · High</div>` +
      ["action: AttachPolicy", "policy: *Admin*", "ip: not seen before"].map((c, i) => `<div id="c${i}" class="mono" style="position:absolute;left:22px;top:${170 + i * 40}px;font:500 22px 'JetBrains Mono',monospace">${c} <span class="tick">✓</span></div>`).join("")) +
    box("find", 500, 340, 368, 220,
      `<div class="pill red" style="left:22px;top:20px;height:44px;font-size:22px">Finding · High</div>` +
      `<div style="position:absolute;left:22px;top:84px;font-size:28px;font-weight:700">Privilege escalation</div>` +
      `<div class="mono" style="position:absolute;left:22px;top:136px;font:500 22px 'JetBrains Mono',monospace;color:#9aa3b5">linked: evt_5b1c<br/>rule priv-escalation v3</div>`) +
    `<div id="np" class="pill green" style="left:500px;top:598px"><span>✓</span>Same input, same result</div>`,
  js: `for (let i = 0; i < 8; i++) show("#e" + i, T.a + i * 0.28, 0.35, 8);
show("#rule", T.b, 0.5);
for (let i = 0; i < 3; i++) show("#c" + i, T.b + 0.7 + i * 0.5, 0.35, 6);
tl.to("#e5", { backgroundColor: "rgba(251,191,36,.16)", color: "#fbbf24", duration: 0.3 }, T.c);
draw("#lk1", T.c + 0.1, 0.3); draw("#lk2", T.c + 0.1, 0.3);
show("#find", T.c + 0.4, 0.5);
show("#np", T.c + 1.4, 0.4);`,
};

// ---------- 03 Correlate ----------
const CX = 434, CY = 300, R = 220;
const nodes = Array.from({ length: 8 }, (_, i) => { const a = ((i * 45 + 22.5 - 90) * Math.PI) / 180; return [Math.round(CX + R * Math.cos(a)), Math.round(CY + R * Math.sin(a))]; });
const stages = ["Recon", "Access", "Escalate", "Exfil"];
const correlate = {
  slug: "correlate", title: "Correlate",
  lede: "Rotating IPs, identities and keys become one campaign, with a reason for every link.",
  captions: [
    "Eight rotating IPs look like eight separate alerts…",
    "…until they share a key, a user-agent and a tempo. Each link has a scored reason.",
    "They become one campaign with a kill-chain stage and a timeline.",
    "The entity graph shows why each piece was linked.",
  ],
  shot: "32-campaign-graph",
  stage:
    svg(nodes.map(([x, y], i) => path(`k${i}`, `M${CX} ${CY} L ${x} ${y}`, "#818cf8", 3)).join("") +
      `<circle id="ring" cx="${CX}" cy="${CY}" r="252" pathLength="1" stroke-dasharray="1 1.2" stroke-dashoffset="1.1" stroke="#34d399" stroke-width="3" stroke-linecap="round"/>`) +
    nodes.map(([x, y], i) => `<div id="n${i}" style="position:absolute;left:${x - 26}px;top:${y - 26}px;width:52px;height:52px;border-radius:50%;background:#2a3047;border:3px solid #fbbf24"></div>`).join("") +
    `<div id="hub" style="position:absolute;left:${CX - 62}px;top:${CY - 62}px;width:124px;height:124px;border-radius:50%;background:#312e81;border:3px solid #818cf8;display:flex;align-items:center;justify-content:center;text-align:center;font-size:24px;font-weight:700;line-height:1.15">svc-ci<br/>key</div>` +
    `<div id="c1" class="pill amber" style="left:0;top:0">8 IPs · 8 alerts?</div>` +
    `<div id="c2" class="pill green" style="left:0;top:0">1 campaign</div>` +
    ["same key +0.42", "same agent +0.31", "same tempo +0.27"].map((r, i) => `<div id="r${i}" class="pill accent" style="left:${[0, 262, 560][i]}px;top:566px;height:48px;font-size:22px">${r}</div>`).join("") +
    stages.map((s, i) => `<div id="g${i}" style="position:absolute;left:${i * 218}px;top:630px;width:206px;height:46px;border-radius:12px;background:#141826;border:1.5px solid #2a3047;text-align:center;line-height:46px;font-size:22px;font-weight:600;color:#9aa3b5">${s}</div>`).join(""),
  js: `for (let i = 0; i < 8; i++) pop("#n" + i, T.a + i * 0.2, 0.3);
show("#c1", T.a + 0.2, 0.4, 6);
hide("#c1", T.b + 0.8, 0.3);
pop("#hub", T.b, 0.4);
for (let i = 0; i < 8; i++) { draw("#k" + i, T.b + 0.35 + i * 0.12, 0.45); tl.to("#n" + i, { borderColor: "#818cf8", duration: 0.2 }, T.b + 0.6 + i * 0.12); }
for (let i = 0; i < 3; i++) show("#r" + i, T.b + 1.3 + i * 0.5, 0.4, 8);
draw("#ring", T.c, 0.9);
show("#c2", T.c + 0.5, 0.4, 6);
for (let i = 0; i < 4; i++) tl.to("#g" + i, i < 3 ? { backgroundColor: "#312e81", borderColor: "#818cf8", color: "#e6e8ef", duration: 0.3 } : { duration: 0.01 }, T.c + 1.0 + i * 0.4);`,
};
// the "1 campaign" pill sits on top of the 8-IP pill's spot; hide-on-swap handled in js
correlate.js = correlate.js.replace(`show("#c2", T.c + 0.5, 0.4, 6);`, `show("#c2", T.c + 0.4, 0.4, 6);`);

// ---------- 04 Investigate ----------
const tools = ["query_events", "get_identity", "related_ips", "read_knowledge"];
const investigate = {
  slug: "investigate", title: "Investigate",
  lede: "AI agents gather evidence through a governed broker. Every claim cites a stored event.",
  captions: [
    "Agents reach evidence only through a tool broker, with masked identifiers.",
    "The verdict separates observed facts, hypotheses and unknowns.",
    "Every claim cites a stored event. A claim with no event is rejected.",
    "The incident workspace keeps the full AI trace for review.",
  ],
  shot: "06-incident-ai-trace",
  stage:
    box("agent", 0, 0, 400, 380,
      `<div class="lbl" style="position:absolute;left:22px;top:18px">INVESTIGATION AGENT</div>` +
      tools.map((t, i) => `<div id="t${i}" class="mono" style="position:absolute;left:22px;top:${66 + i * 52}px;font:500 22px/44px 'JetBrains Mono',monospace">${t} <span class="tick">✓</span></div>`).join("") +
      `<div id="bk" class="lbl" style="position:absolute;left:22px;top:290px;line-height:1.35;color:#818cf8">via tool broker<br/>allowlist · masked IDs</div>`) +
    box("ground", 0, 410, 400, 160,
      `<div class="lbl" style="position:absolute;left:22px;top:16px">GROUNDING CHECK</div>` +
      [["claim 1", "evt_4f2a"], ["claim 2", "evt_91c0"]].map(([c, e], i) => `<div id="gr${i}" class="mono" style="position:absolute;left:22px;top:${58 + i * 44}px;font:500 22px/40px 'JetBrains Mono',monospace">${c} → ${e} <span class="tick">✓</span></div>`).join("")) +
    box("verdict", 432, 0, 436, 570,
      `<div class="lbl" style="position:absolute;left:24px;top:18px">VERDICT</div>` +
      [["OBSERVED", "#34d399", "Key created from a new IP", "evt_4f2a"], ["HYPOTHESIS", "#fbbf24", "CI key was stolen", "evt_91c0"], ["UNKNOWN", "#9aa3b5", "How the key leaked", ""]].map(([l, c, t, e], i) =>
        `<div id="v${i}" style="position:absolute;left:24px;top:${70 + i * 164}px;width:390px"><div style="font:700 22px/1 Inter;letter-spacing:.08em;color:${c}">${l}</div><div style="margin-top:14px;font-size:26px;font-weight:600;line-height:1.25">${t}</div>${e ? `<div class="pill accent" style="position:relative;margin-top:14px;height:40px;font:500 20px 'JetBrains Mono',monospace;display:inline-flex">${e}</div>` : `<div style="margin-top:14px;font-size:22px;color:#9aa3b5">Left open, not guessed</div>`}</div>`).join("")) +
    `<div id="rej" class="pill red" style="left:0;top:606px"><span>✕</span>No stored event → run rejected</div>`,
  js: `for (let i = 0; i < 4; i++) show("#t" + i, T.a + i * 0.55, 0.4, 8);
show("#bk", T.a + 2.4, 0.4, 6);
show("#verdict", T.b, 0.5);
for (let i = 0; i < 3; i++) show("#v" + i, T.b + 0.6 + i * 0.7, 0.4, 8);
show("#ground", T.c, 0.5);
for (let i = 0; i < 2; i++) show("#gr" + i, T.c + 0.6 + i * 0.5, 0.35, 6);
show("#rej", T.c + 1.8, 0.4, 8);`,
};

// ---------- 05 Respond ----------
const respond = {
  slug: "respond", title: "Respond",
  lede: "See how far the attack got and what it could reach next. People run the plan.",
  captions: [
    "Vigil maps what the compromised identity could reach next.",
    "It names the one permission to remove to cut the path.",
    "A plan with copy-ready commands. You run it; Vigil never changes your cloud.",
    "Review the plan, run it yourself, and Vigil verifies the result.",
  ],
  shot: "36-campaign-response",
  stage:
    svg(path("ar1", "M190 146 L 240 146", "#f87171") + path("ar2", "M440 130 L 540 66", "#f87171") + path("ar3", "M440 162 L 540 226", "#f87171") +
      `<g id="cut"><path d="M470 176 L 510 216 M510 176 L 470 216" stroke="#fbbf24" stroke-width="7" stroke-linecap="round"/></g>`) +
    box("na", 0, 110, 190, 72, `<div style="line-height:72px;text-align:center;font-size:24px;font-weight:700;color:#f87171">ci-key</div>`) +
    box("nb", 240, 110, 200, 72, `<div style="line-height:72px;text-align:center;font-size:24px;font-weight:600">role: editor</div>`) +
    box("nc", 540, 30, 220, 72, `<div style="line-height:72px;text-align:center;font-size:24px;font-weight:600">read secrets</div>`) +
    box("nd", 540, 190, 220, 72, `<div style="line-height:72px;text-align:center;font-size:24px;font-weight:600">project admin</div>`) +
    `<div id="cutp" class="pill amber" style="left:0;top:296px;height:48px;font-size:22px">remove one permission</div><div id="cl" class="pill green" style="left:400px;top:296px;height:48px;font-size:22px"><span>✓</span>path to admin cut</div>` +
    box("plan", 0, 372, 868, 308,
      `<div class="lbl" style="position:absolute;left:24px;top:18px">RESPONSE PLAN · DRAFT</div>` +
      `<div id="code" style="position:absolute;left:24px;top:60px;width:820px;height:136px;border-radius:12px;background:#05070d;padding:16px 20px;font:500 24px/1.55 'JetBrains Mono',monospace;color:#c7d2fe">gcloud projects remove-iam-policy-binding \\<br/>&nbsp;&nbsp;prod --role=roles/owner \\<br/>&nbsp;&nbsp;--member=serviceAccount:ci@prod</div>` +
      `<div id="b1" class="pill accent" style="left:24px;top:222px">1 Approve</div>` +
      `<div id="b2" class="pill" style="left:226px;top:222px">2 You run it</div>` +
      `<div id="b3" class="pill green" style="left:440px;top:222px"><span>✓</span>3 Vigil verifies</div>`),
  js: `pop("#na", T.a, 0.35); draw("#ar1", T.a + 0.5, 0.4); pop("#nb", T.a + 0.8, 0.35);
draw("#ar2", T.a + 1.3, 0.5); draw("#ar3", T.a + 1.3, 0.5); pop("#nc", T.a + 1.7, 0.35); pop("#nd", T.a + 1.7, 0.35);
tl.fromTo("#cut", { opacity: 0, scale: 0.4, transformOrigin: "490px 196px" }, { opacity: 1, scale: 1, duration: 0.35, ease: "back.out(2)" }, T.b);
tl.to("#ar3", { stroke: "#4b5563", duration: 0.3 }, T.b + 0.2);
tl.to("#nd", { opacity: 0.45, duration: 0.3 }, T.b + 0.3);
show("#cutp", T.b + 0.8, 0.4, 8);
show("#cl", T.b + 2.6, 0.4, 8);
show("#plan", T.c, 0.5);
show("#b1", T.c + 0.9, 0.35, 6); show("#b2", T.c + 1.6, 0.35, 6); show("#b3", T.c + 2.3, 0.35, 6);`,
};

// ---------- 06 Decide & learn ----------
const decide = {
  slug: "decide", title: "Decide & learn",
  lede: "A person approves verdicts, plans and new knowledge. Critical plans need two.",
  captions: [
    "People approve verdicts and plans. Critical plans need two different people.",
    "Analyst feedback can become knowledge, like trusted identities.",
    "A different person must approve it before agents can use it.",
    "Verdicts, plans and knowledge all wait for a person to approve.",
  ],
  shot: "35-campaign-verdict-v2",
  stage:
    box("vd", 0, 0, 868, 290,
      `<div class="lbl" style="position:absolute;left:28px;top:20px">RESPONSE PLAN</div>` +
      `<div style="position:absolute;left:28px;top:56px;font-size:34px;font-weight:700">Contain the campaign</div>` +
      `<div class="pill red" style="left:600px;top:44px;height:44px;font-size:22px">Critical</div>` +
      [["A", "Admin 1", 28], ["B", "Admin 2", 330]].map(([l, n, x], i) =>
        `<div id="ap${i}" style="position:absolute;left:${x}px;top:140px;width:290px;height:100px"><div style="position:absolute;left:0;top:10px;width:72px;height:72px;border-radius:50%;background:#312e81;border:3px solid #818cf8;text-align:center;line-height:66px;font-size:30px;font-weight:700">${l}</div><div style="position:absolute;left:92px;top:12px;font-size:26px;font-weight:600">${n}</div><div id="ok${i}" class="tick" style="position:absolute;left:92px;top:50px;font-size:24px">✓ approved</div></div>`).join("")) +
    box("kn", 0, 330, 868, 220,
      `<div class="lbl" style="position:absolute;left:28px;top:20px">KNOWLEDGE · PROPOSED</div>` +
      `<div id="kt" style="position:absolute;left:28px;top:60px;font-size:30px;font-weight:600">ci-deployer rotates keys nightly</div>` +
      `<div id="kl" class="lbl" style="position:absolute;left:28px;top:108px;color:#9aa3b5">Known benign pattern</div>` +
      `<div id="st1" class="pill amber" style="left:28px;top:146px">Waiting for a different approver</div>` +
      `<div id="st2" class="pill green" style="left:28px;top:146px"><span>✓</span>Approved · now used by agents</div>`) +
    `<div id="loop" class="pill accent" style="left:0;top:594px"><span>↻</span>Feeds the next investigation</div>`,
  js: `show("#vd", T.a, 0.5);
show("#ap0", T.a + 0.9, 0.4, 8); show("#ap1", T.a + 1.7, 0.4, 8);
show("#kn", T.b, 0.5);
show("#kt", T.b + 0.7, 0.45, 8);
show("#kl", T.b + 1.9, 0.4, 6);
show("#st1", T.b + 3.0, 0.4, 6);
hide("#st1", T.c + 0.2, 0.25);
show("#st2", T.c + 0.5, 0.4, 6);
show("#loop", T.c + 1.4, 0.4, 8);`,
};

// order matches the landing page steps
export const modules = [collect, detect, correlate, investigate, respond, decide].map((m, i) => ({ ...m, index: i, t: T }));
