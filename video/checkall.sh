#!/usr/bin/env bash
# Runs `hyperframes check` on every module project and prints a one-line-per-finding summary.
cd "$(dirname "$0")"
for d in collect detect correlate investigate respond decide; do
  echo "== $d"
  (cd "$d" && npx hyperframes check --json 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s.slice(s.indexOf("{\n")));const f=[...(j.lint?.findings||[]),...(j.layout?.findings||[]),...(j.craft?.findings||[]),...(j.motion?.findings||[]),...(j.contrast?.findings||[]),...(j.runtime?.findings||[])];console.log("ok",j.ok);for(const x of f)console.log(" ",x.severity,x.code,x.selector||"",(x.message||"").slice(0,150),x.time??"")})')
done
