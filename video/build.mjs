// Generates one HyperFrames project per module (the six steps of "How it works") into video/<slug>/.
//   node video/build.mjs        → writes video/<slug>/{index.html,hyperframes.json,assets/*}
//   node video/render.mjs       → renders each to site/public/videos/<slug>.mp4 (+ poster .jpg)
// Screens are the real ones from docs/wiki/images; everything else is drawn here.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { modules, DURATION } from "./modules.mjs";

const root = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(root, "..");
const wiki = path.join(repo, "docs/wiki/images");
const STAGE_W = 868, STAGE_H = 680;

const css = fs.readFileSync(path.join(root, "shared.css"), "utf8");

function page(m, shotH) {
  const pan = Math.max(0, Math.round((STAGE_W * shotH) / 1600 - STAGE_H));
  const shotDisplayH = Math.round((STAGE_W * shotH) / 1600);
  const shotTop = shotDisplayH < STAGE_H ? Math.round((STAGE_H - shotDisplayH) / 2) : 0;
  const dots = modules.map((x, i) => `<i class="${i === m.index ? "on" : ""}"></i>`).join("");
  const caps = m.captions.map((c, i) => `<p class="cap" id="cap${i}">${c}</p>`).join("");
  const sceneCss = css.replace(/^html, body.*$/m, "").replace(/^#root .*$/m, "").replace("#scene {", "#root { color: var(--ink); font-family: Inter, sans-serif;");
  const index = `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=1920, height=1080" />
<script src="https://cdn.jsdelivr.net/npm/gsap@3.15.0/dist/gsap.min.js"></script>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
html, body { width: 1920px; height: 1080px; overflow: hidden; background: #0b0d14; }
</style>
</head>
<body>
<div id="root" data-composition-id="main" data-start="0" data-duration="${DURATION}" data-width="1920" data-height="1080">
  <div id="scene" data-composition-id="scene" data-composition-src="compositions/scene.html" data-start="0" data-duration="${DURATION}" data-track-index="1" data-track-kind="graphics" data-width="1920" data-height="1080"></div>
</div>
<script>
window.__timelines = window.__timelines || {};
window.__timelines["main"] = gsap.timeline({ paused: true });
</script>
</body>
</html>
`;
  const scene = `<template>
<style>
${sceneCss}
${m.css ?? ""}
</style>
<div id="root" data-composition-id="scene" data-width="1920" data-height="1080">
  <div class="glow"></div>
  <div id="left">
    <p id="badge">STEP ${String(m.index + 1).padStart(2, "0")} OF 06</p>
    <h1 id="title">${m.title.split(" ").map((w) => `<span class="w">${w}</span>`).join(" ")}</h1>
    <p id="lede">${m.lede}</p>
    <div id="caps">${caps}</div>
    <div id="dots">${dots}<span>Vigil</span></div>
  </div>
  <div id="stage">
    <div id="zoom"><div id="draw">${m.stage}</div>
    <div id="shot" data-layout-allow-overflow><div id="shot-in" style="top:${shotTop}px"><img id="shot-img" src="assets/shot.jpg" alt="" width="${STAGE_W}" height="${shotDisplayH}" /></div><p id="shot-tag">In Vigil · demo data</p></div></div>
  </div>
</div>
<script>
const tl = gsap.timeline({ paused: true });
const E = "power3.out";
const show = (sel, at, d = 0.4, y = 14) => tl.fromTo(sel, { opacity: 0, y, filter: "blur(6px)" }, { opacity: 1, y: 0, filter: "blur(0px)", duration: d, ease: E }, at);
const pop = (sel, at, d = 0.35) => tl.fromTo(sel, { opacity: 0, scale: 0.86 }, { opacity: 1, scale: 1, duration: d, ease: "back.out(1.4)" }, at);
const hide = (sel, at, d = 0.25) => tl.to(sel, { opacity: 0, duration: d, ease: "power2.in" }, at);
const draw = (sel, at, d = 0.6) => tl.fromTo(sel, { strokeDashoffset: 1.1 }, { strokeDashoffset: 0, duration: d, ease: "power2.inOut" }, at);
const T = ${JSON.stringify(m.t)};

// the stage builds in; the header is on screen from frame 0 (it is the poster)
show("#stage", 0.3, 0.6, 18);

// captions: one per phase, swapped in place
const caps = [T.a, T.b, T.c, T.d];
caps.forEach((at, i) => {
  show("#cap" + i, at, 0.4, 10);
  if (i < caps.length - 1) hide("#cap" + i, caps[i + 1] - 0.3, 0.25);
});

${m.js}

// real screen: the drawn explainer fades out, the product screen pans
hide("#draw", T.d - 0.3, 0.35);
tl.fromTo("#shot", { opacity: 0, scale: 1.03 }, { opacity: 1, scale: 1, duration: 0.6, ease: "power2.out" }, T.d - 0.1);
${pan > 0 ? `tl.fromTo("#shot-in", { y: 0 }, { y: -${pan}, duration: ${DURATION} - T.d - 1.8, ease: "power1.inOut" }, T.d + 1.0);` : ""}
tl.fromTo("#shot-tag", { opacity: 0 }, { opacity: 1, duration: 0.4, ease: E }, T.d + 0.5);

window.__timelines["scene"] = tl;
</script>
</template>
`;
  return { index, scene };
}

const only = process.argv.slice(2);
for (const m of modules.filter((x) => !only.length || only.includes(x.slug))) {
  const dir = path.join(root, m.slug);
  fs.mkdirSync(path.join(dir, "assets/logos"), { recursive: true });
  fs.writeFileSync(path.join(dir, "hyperframes.json"), JSON.stringify({
    $schema: "https://hyperframes.heygen.com/schema/hyperframes.json",
    registry: "https://raw.githubusercontent.com/heygen-com/hyperframes/main/registry",
    paths: { blocks: "compositions", components: "compositions/components", assets: "assets" },
    media: { autoProxy: true },
  }, null, 2) + "\n");
  // real product screen -> jpg (Chromium decodes either; jpg keeps the render path simple)
  const src = path.join(wiki, `${m.shot}.webp`);
  const out = path.join(dir, "assets/shot.jpg");
  execFileSync("ffmpeg", ["-y", "-v", "error", "-i", src, "-q:v", "3", out]);
  const dims = execFileSync("ffprobe", ["-v", "error", "-show_entries", "stream=width,height", "-of", "csv=p=0", out]).toString().trim().split(",").map(Number);
  for (const f of fs.readdirSync(path.join(wiki, "logos"))) fs.copyFileSync(path.join(wiki, "logos", f), path.join(dir, "assets/logos", f));
  const { index, scene } = page(m, dims[1]);
  fs.mkdirSync(path.join(dir, "compositions"), { recursive: true });
  fs.writeFileSync(path.join(dir, "index.html"), index);
  fs.writeFileSync(path.join(dir, "compositions/scene.html"), scene);
  console.log("built", m.slug);
}
