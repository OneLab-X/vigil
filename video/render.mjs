// Renders every module project to site/public/videos/<slug>.mp4 (+ a poster .jpg taken from the end of the drawn explainer).
//   node video/render.mjs [slug...]
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { modules } from "./modules.mjs";

const root = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(root, "../site/public/videos");
fs.mkdirSync(out, { recursive: true });
const only = process.argv.slice(2);
for (const m of modules.filter((x) => !only.length || only.includes(x.slug))) {
  const dir = path.join(root, m.slug);
  const mp4 = path.join(out, `${m.slug}.mp4`);
  console.log("render", m.slug);
  execFileSync("npx", ["hyperframes", "render", "--output", mp4, "--fps", "30", "--crf", "27", "--quiet"], { cwd: dir, stdio: "inherit" });
  execFileSync("ffmpeg", ["-y", "-v", "error", "-ss", String(m.t.c + 2.2), "-i", mp4, "-frames:v", "1", "-vf", "scale=1280:-2", "-q:v", "4", path.join(out, `${m.slug}.jpg`)]);
}
