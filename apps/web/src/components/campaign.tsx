"use client";
import Link from "next/link";
import * as React from "react";
import { GitMerge, Link2, List, Network, Scissors, Unlink, Users } from "lucide-react";
import { api, useAct, useApi } from "@/lib/api";
import { cn, fmtTime } from "@/lib/utils";
import { useCan } from "@/components/shell";
import { Button, Card, ErrorBox, Input, Loading, Select, Severity, Table, Tag, Td } from "@/components/ui";

// ---------- stages ----------
export const STAGES = [
  "reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion",
  "credential_access", "discovery", "lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
] as const;
export const stageLabel = (s?: string | null) => (s ? s.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase()) : "—");
const sIdx = (s?: string | null) => (s ? STAGES.indexOf(s as (typeof STAGES)[number]) : -1);
/** Four bands, early → late; colour is never the only cue (labels and legend carry the stage name). */
const band = (s?: string | null) => { const i = sIdx(s); return i < 0 ? 0 : i <= 1 ? 1 : i <= 6 ? 2 : i <= 9 ? 3 : 4; };
const BAND_FILL = ["fill-slate-400", "fill-sky-500", "fill-amber-500", "fill-orange-500", "fill-red-600"];
const BAND_STROKE = ["stroke-slate-400", "stroke-sky-500", "stroke-amber-500", "stroke-orange-500", "stroke-red-600"];
const BAND_BG = ["bg-slate-400", "bg-sky-500", "bg-amber-500", "bg-orange-500", "bg-red-600"];
const BAND_NAME = ["no stage", "reconnaissance", "access & foothold", "credentials & discovery", "collection & impact"];

export function StageBar({ achieved, attempted }: { achieved?: string | null; attempted?: string | null }) {
  const a = sIdx(achieved), t = sIdx(attempted);
  return (
    <div>
      <div className="flex gap-0.5" role="img" aria-label={`Achieved: ${stageLabel(achieved)}; attempted: ${stageLabel(attempted)}`}>
        {STAGES.map((s, i) => (
          <div key={s} title={`${stageLabel(s)}${i <= a ? " — achieved" : i <= t ? " — attempted" : ""}`}
            className={cn("h-2 flex-1 rounded-sm", i <= a ? BAND_BG[band(s)] : i <= t ? cn(BAND_BG[band(s)], "opacity-30") : "bg-panel-2")} />
        ))}
      </div>
      <div className="mt-1 flex justify-between text-[11px] text-muted">
        <span>Achieved: <b className="text-fg">{stageLabel(achieved)}</b></span>
        <span>Attempted: <b className="text-fg">{stageLabel(attempted)}</b></span>
      </div>
    </div>
  );
}

// ---------- header ----------
export function CampaignHeader({ incidentId, inc }: { incidentId: string; inc: any }) {
  const q = useApi<any>(["incident-campaign", incidentId], `/incidents/${incidentId}/campaign`, { refetchInterval: 15_000 });
  if (q.isLoading) return null;
  if (q.error) return <ErrorBox error={q.error} />;
  const { summary: s, kind, campaignScore, mergedInto, continuationOf } = q.data;
  const stat = (label: string, value: React.ReactNode, sub?: React.ReactNode) => (
    <div className="min-w-[96px]"><div className="text-[11px] uppercase tracking-wide text-muted">{label}</div><div className="text-lg font-semibold tabular-nums">{value}</div>{sub && <div className="text-[11px] text-muted">{sub}</div>}</div>
  );
  return (
    <Card title={<span className="flex items-center gap-2"><Users className="size-4" />{kind === "campaign" ? "Campaign" : "Activity"} overview</span>}
      actions={<>{kind === "campaign" && <Tag className="text-accent">campaign</Tag>}{campaignScore != null && <span className="text-xs text-muted">link score {Number(campaignScore).toFixed(2)}</span>}</>}>
      {mergedInto && <p className="mb-3 rounded-md border border-amber-500/30 bg-amber-500/5 p-2 text-[13px]">This incident was merged into <Link className="text-accent underline" href={`/incidents/${mergedInto}`}>another incident</Link>.</p>}
      {continuationOf && <p className="mb-3 text-[13px] text-muted">Continues <Link className="text-accent underline" href={`/incidents/${continuationOf}`}>an earlier campaign</Link> that reached its size limit.</p>}
      <StageBar achieved={inc.stage} attempted={inc.attemptedStage} />
      <div className="mt-4 flex flex-wrap gap-x-6 gap-y-3">
        {stat("Actors", s.actors.total, `${s.actors.ips} IPs · ${s.actors.principals} identities · ${s.actors.access_keys} keys`)}
        {stat("Infrastructure", s.actors.asns || s.actors.netblocks, s.actors.asns ? `${s.actors.asns} ASNs · ${s.actors.netblocks} netblocks` : `${s.actors.netblocks} netblocks`)}
        {stat("Clients", s.actors.user_agents, "distinct fingerprints")}
        {stat("Events", s.events.total, <><span className="text-emerald-600 dark:text-emerald-400">{s.events.succeeded} succeeded</span> · {s.events.failed_or_denied} failed/denied</>)}
        {stat("Detections", s.findings, `${s.rules.length} rules`)}
        {stat("Duration", s.duration_minutes >= 120 ? `${Math.round(s.duration_minutes / 60)} h` : `${s.duration_minutes} min`, `${fmtTime(s.first_seen)}`)}
      </div>
      {(s.top.asns.length > 0 || s.top.targets.length > 0) && (
        <div className="mt-4 grid gap-3 md:grid-cols-2">
          {s.top.asns.length > 0 && <div><div className="mb-1 text-[11px] uppercase text-muted">Networks</div><div className="flex flex-wrap gap-1">{s.top.asns.map((a: any) => <Tag key={a.value} className="mono">{a.value}{a.org ? ` ${a.org}` : ""}</Tag>)}</div></div>}
          {s.top.targets.length > 0 && <div><div className="mb-1 text-[11px] uppercase text-muted">Top targets</div><div className="flex flex-wrap gap-1">{s.top.targets.map((t: any) => <Tag key={t.value} className="mono">{t.value} · {t.events}</Tag>)}</div></div>}
        </div>
      )}
      {Object.keys(s.behavior).length > 0 && (
        <div className="mt-3"><div className="mb-1 text-[11px] uppercase text-muted">Behaviour (strongest observed)</div>
          <div className="flex flex-wrap gap-1">{Object.entries(s.behavior).slice(0, 10).map(([k, v]) => <Tag key={k}>{k.replace(/_/g, " ")} {Number(v).toLocaleString(undefined, { maximumFractionDigits: 2 })}</Tag>)}</div>
        </div>
      )}
    </Card>
  );
}

// ---------- graph ----------
const ACTOR_TYPES = ["principal", "access_key", "ip", "user_agent_fp", "netblock", "asn"];
const TARGET_TYPES = ["path_template", "resource"];
const TYPE_LABEL: Record<string, string> = { principal: "identity", access_key: "access key", ip: "IP", user_agent_fp: "client", netblock: "netblock", asn: "ASN", path_template: "endpoint", resource: "resource" };

export function CampaignGraph({ incidentId }: { incidentId: string }) {
  const q = useApi<any>(["incident-graph", incidentId], `/incidents/${incidentId}/graph`);
  const [view, setView] = React.useState<"graph" | "list">("graph");
  const [sel, setSel] = React.useState<string | null>(null);
  const [types, setTypes] = React.useState<Set<string>>(new Set([...ACTOR_TYPES, ...TARGET_TYPES]));
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const g = q.data;
  const nodes: any[] = g.nodes.filter((n: any) => n.kind === "finding" || types.has(n.type));
  const ids = new Set(nodes.map((n) => n.id));
  const edges: any[] = g.edges.filter((e: any) => ids.has(e.from) && ids.has(e.to));
  const cols = [
    nodes.filter((n) => n.kind === "entity" && ACTOR_TYPES.includes(n.type)).sort((a, b) => ACTOR_TYPES.indexOf(a.type) - ACTOR_TYPES.indexOf(b.type) || b.events - a.events),
    nodes.filter((n) => n.kind === "finding"),
    nodes.filter((n) => n.kind === "entity" && TARGET_TYPES.includes(n.type)).sort((a, b) => b.events - a.events),
  ];
  const ROW = 26, TOP = 28, W = 960, X = [12, 360, 660], BOXW = [260, 240, 288];
  const pos = new Map<string, { x: number; y: number; col: number }>();
  cols.forEach((c, ci) => c.forEach((n, i) => pos.set(n.id, { x: X[ci]!, y: TOP + i * ROW, col: ci })));
  const H = TOP + Math.max(1, ...cols.map((c) => c.length)) * ROW + 8;
  const near = sel ? new Set([sel, ...edges.filter((e) => e.from === sel || e.to === sel).flatMap((e) => [e.from, e.to])]) : null;
  const selNode = sel ? g.nodes.find((n: any) => n.id === sel) : null;
  const anchor = (id: string, side: "l" | "r") => { const p = pos.get(id)!; return { x: side === "r" ? p.x + BOXW[p.col]! : p.x, y: p.y + 10 }; };

  return (
    <div className="p-3">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="flex rounded-md border border-border">
          <button className={cn("flex items-center gap-1 px-2 py-1 text-xs", view === "graph" && "bg-panel-2 font-medium")} onClick={() => setView("graph")} aria-pressed={view === "graph"}><Network className="size-3.5" />Graph</button>
          <button className={cn("flex items-center gap-1 px-2 py-1 text-xs", view === "list" && "bg-panel-2 font-medium")} onClick={() => setView("list")} aria-pressed={view === "list"}><List className="size-3.5" />List</button>
        </div>
        {[...ACTOR_TYPES, ...TARGET_TYPES].map((t) => (
          <label key={t} className="flex items-center gap-1 text-xs text-muted">
            <input type="checkbox" checked={types.has(t)} onChange={(e) => { const n = new Set(types); if (e.target.checked) n.add(t); else n.delete(t); setTypes(n); }} />{TYPE_LABEL[t]}
          </label>
        ))}
        {g.truncated && <Tag className="text-amber-600">truncated to {g.limits.findings} detections / {g.limits.entities} entities</Tag>}
      </div>
      {view === "list" ? (
        <Table head={["Detection", "Stage", "Entities (★ = reason it was linked)"]}>
          {cols[1]!.map((f) => (
            <tr key={f.id}>
              <Td className="max-w-xs text-[13px]"><div className="font-medium">{f.label}</div><div className="mono text-[11px] text-muted">{f.ruleId} · {f.linkDecision ?? "—"}{f.linkScore != null ? ` · ${Number(f.linkScore).toFixed(2)}` : ""}</div></Td>
              <Td className="text-xs">{stageLabel(f.stage)}</Td>
              <Td><div className="flex flex-wrap gap-1">{edges.filter((e) => e.from === f.id).map((e) => { const n = g.nodes.find((x: any) => x.id === e.to); return <Tag key={e.to} className={cn("mono", e.linking && "border-accent text-accent")}>{e.linking ? "★ " : ""}{TYPE_LABEL[n.type]}: {n.label}</Tag>; })}</div></Td>
            </tr>
          ))}
        </Table>
      ) : (
        <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_260px]">
          <div className="overflow-x-auto rounded-md border border-border bg-panel">
            <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full min-w-[640px]" role="group" aria-label="Campaign graph: actors, detections and targets">
              {["Actors & infrastructure", "Detections", "Targets"].map((t, i) => <text key={t} x={X[i]} y={14} className="fill-muted text-[11px] font-semibold uppercase">{t}</text>)}
              {edges.map((e, i) => {
                const a = pos.get(e.from)!, b = pos.get(e.to)!;
                const [from, to] = a.col <= b.col ? [anchor(e.from, "r"), anchor(e.to, "l")] : [anchor(e.to, "r"), anchor(e.from, "l")];
                if (a.col === b.col) return null;
                const mx = (from.x + to.x) / 2;
                const dim = near && !(near.has(e.from) && near.has(e.to));
                return (
                  <path key={i} d={`M${from.x},${from.y} C${mx},${from.y} ${mx},${to.y} ${to.x},${to.y}`} fill="none"
                    className={cn(e.linking ? "stroke-accent" : "stroke-border", dim && "opacity-15")} strokeWidth={e.linking ? 2 : 1} strokeDasharray={e.kind.startsWith("in_") ? "3 3" : undefined}>
                    <title>{e.linking ? "Link reason: this shared entity tied the detection to the campaign" : e.kind === "observed" ? `Observed in ${e.events ?? 0} event(s)` : `Address is in this ${e.kind.slice(3)}`}</title>
                  </path>
                );
              })}
              {[...pos.entries()].map(([id, p]) => {
                const n = g.nodes.find((x: any) => x.id === id);
                const dim = near && !near.has(id);
                const w = BOXW[p.col]!;
                return (
                  <g key={id} transform={`translate(${p.x},${p.y})`} className={cn("cursor-pointer", dim && "opacity-30")} onClick={() => setSel(sel === id ? null : id)}
                    role="button" tabIndex={0} aria-pressed={sel === id} aria-label={n.kind === "finding" ? `Detection ${n.label}` : `${TYPE_LABEL[n.type]} ${n.label}`}
                    onKeyDown={(ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); setSel(sel === id ? null : id); } }}>
                    <rect width={w} height={20} rx={4} className={cn("fill-panel-2 stroke-border", sel === id && "stroke-accent")} strokeWidth={sel === id ? 2 : 1} />
                    {n.kind === "finding" && <rect width={4} height={20} rx={2} className={BAND_FILL[band(n.stage)]} />}
                    <text x={n.kind === "finding" ? 10 : 6} y={14} className="fill-fg text-[11px]">
                      {n.kind === "entity" && <tspan className="fill-muted">{TYPE_LABEL[n.type]} </tspan>}
                      {String(n.label).length > 34 ? `${String(n.label).slice(0, 33)}…` : n.label}
                    </text>
                    <title>{n.kind === "finding" ? `${n.label} (${n.ruleId}) — ${stageLabel(n.stage)}` : `${TYPE_LABEL[n.type]}: ${n.value} — ${n.events} events${n.attributes?.prevalence != null ? ` · seen with ${Math.round(n.attributes.prevalence * 100)}% of actors` : ""}`}</title>
                  </g>
                );
              })}
            </svg>
          </div>
          <div className="space-y-2 text-[13px]">
            {!selNode && <p className="text-xs text-muted">Select a node to highlight what it connects to. Thick accent lines are the entities that caused a detection to be linked into this campaign.</p>}
            {selNode && (
              <div className="rounded-md border border-border p-3">
                <div className="text-[11px] uppercase text-muted">{selNode.kind === "finding" ? "Detection" : TYPE_LABEL[selNode.type]}</div>
                <div className="mono break-all font-medium">{selNode.kind === "finding" ? selNode.label : selNode.value}</div>
                {selNode.kind === "finding" ? (
                  <div className="mt-1 space-y-1 text-xs text-muted"><div><Severity value={selNode.severity} /> · {stageLabel(selNode.stage)}</div><div>{selNode.eventCount} events · {fmtTime(selNode.firstSeen)}</div><div>Linked by: {selNode.linkDecision ?? "—"}{selNode.linkScore != null ? ` (${Number(selNode.linkScore).toFixed(2)})` : ""}</div></div>
                ) : (
                  <div className="mt-1 space-y-1 text-xs text-muted">
                    <div>{selNode.events} events</div>
                    {selNode.attributes?.org && <div>{selNode.attributes.org}</div>}
                    {selNode.attributes?.ua_class && <div>client class: {selNode.attributes.ua_class}</div>}
                    {selNode.attributes?.prevalence != null && <div>seen with {Math.round(selNode.attributes.prevalence * 100)}% of actors</div>}
                    {(selNode.type === "ip" || selNode.type === "principal") && <Link className="text-accent underline" href={`/events?${selNode.type === "ip" ? "sourceIp" : "principal"}=${encodeURIComponent(selNode.value)}`}>Show events</Link>}
                  </div>
                )}
              </div>
            )}
            <div className="space-y-1 text-[11px] text-muted">
              {BAND_NAME.slice(1).map((b, i) => <div key={b} className="flex items-center gap-1.5"><span className={cn("inline-block size-2.5 rounded-sm", BAND_BG[i + 1])} />{b}</div>)}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------- timeline ----------
export function CampaignTimeline({ incidentId, onOpenEvent }: { incidentId: string; onOpenEvent: (id: string) => void }) {
  const q = useApi<any>(["incident-timeline", incidentId], `/incidents/${incidentId}/timeline`);
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const t = q.data;
  if (!t.events.length) return <p className="p-6 text-center text-sm text-muted">No events.</p>;
  const t0 = Date.parse(t.events[0].ts), t1 = Math.max(Date.parse(t.events[t.events.length - 1].ts), t0 + 60_000);
  const LABEL = 210, W = 980, ROW = 24, TOP = 22;
  const x = (ts: string) => LABEL + ((Date.parse(ts) - t0) / (t1 - t0)) * (W - LABEL - 12);
  const laneIdx = new Map<string, number>(t.lanes.map((l: any, i: number) => [l.actor, i]));
  const H = TOP + t.lanes.length * ROW + 24;
  const ticks = Array.from({ length: 5 }, (_, i) => t0 + ((t1 - t0) * i) / 4);
  const actorLabel = (a: string) => a === "other" ? "other actors" : a.replace(/^ip:/, "").replace(/^principal:/, "").replace(/^ua:/, "client ");
  return (
    <div className="p-3">
      <div className="mb-2 flex flex-wrap items-center gap-3 text-[11px] text-muted">
        {BAND_NAME.slice(1).map((b, i) => <span key={b} className="flex items-center gap-1"><span className={cn("inline-block size-2.5 rounded-full", BAND_BG[i + 1])} />{b}</span>)}
        <span className="flex items-center gap-1"><svg width="10" height="10"><circle cx="5" cy="5" r="4" className="fill-muted" /></svg>succeeded</span>
        <span className="flex items-center gap-1"><svg width="10" height="10"><circle cx="5" cy="5" r="3.5" fill="none" className="stroke-muted" strokeWidth="1.5" /></svg>failed / denied</span>
        {t.truncated && <Tag className="text-amber-600">first 2,000 events</Tag>}
      </div>
      <div className="overflow-x-auto rounded-md border border-border bg-panel">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full min-w-[640px]" role="group" aria-label="Attack timeline by actor">
          {ticks.map((tk, i) => (
            <g key={i}>
              <line x1={x(new Date(tk).toISOString())} x2={x(new Date(tk).toISOString())} y1={TOP - 6} y2={H - 20} className="stroke-border" strokeDasharray="2 3" />
              <text x={x(new Date(tk).toISOString())} y={H - 6} textAnchor={i === 0 ? "start" : i === 4 ? "end" : "middle"} className="fill-muted text-[10px]">{new Date(tk).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}</text>
            </g>
          ))}
          {t.lanes.map((l: any, i: number) => (
            <g key={l.actor}>
              {i % 2 === 0 && <rect x={0} y={TOP + i * ROW} width={W} height={ROW} className="fill-panel-2" opacity={0.5} />}
              <text x={8} y={TOP + i * ROW + 15} className="mono fill-fg text-[11px]">{actorLabel(l.actor).slice(0, 30)}<title>{l.actor} — {l.events} events</title></text>
            </g>
          ))}
          {t.events.map((e: any) => {
            const cy = TOP + (laneIdx.get(e.actor) ?? 0) * ROW + ROW / 2;
            const b = band(e.stage);
            return (
              <circle key={e.id} cx={x(e.ts)} cy={cy} r={e.succeeded ? 4 : 3.5} className={cn("cursor-pointer", e.succeeded ? BAND_FILL[b] : cn("fill-panel", BAND_STROKE[b]))} strokeWidth={e.succeeded ? 0 : 1.5}
                onClick={() => onOpenEvent(e.id)}>
                <title>{`${fmtTime(e.ts)} · ${e.label ?? ""} · ${e.status ?? ""} · ${stageLabel(e.stage)}${e.ruleId ? ` · ${e.ruleId}` : ""}`}</title>
              </circle>
            );
          })}
        </svg>
      </div>
      {t.gaps.length > 0 && <p className="mt-2 text-xs text-muted">Quiet periods: {t.gaps.slice(0, 5).map((g: any) => `${fmtTime(g.from)} → ${fmtTime(g.to)} (${g.minutes} min)`).join("; ")}</p>}
      <details className="mt-2"><summary className="cursor-pointer text-xs text-muted">Events as a list</summary>
        <Table head={["Time", "Actor", "Event", "Result", "Stage"]}>
          {t.events.slice(0, 300).map((e: any) => (
            <tr key={e.id} className="cursor-pointer hover:bg-panel-2" onClick={() => onOpenEvent(e.id)}>
              <Td className="whitespace-nowrap text-xs text-muted">{fmtTime(e.ts)}</Td><Td className="mono text-xs">{actorLabel(e.actor)}</Td>
              <Td className="mono max-w-[280px] truncate text-xs">{e.label}</Td><Td className="text-xs">{e.succeeded ? "succeeded" : String(e.status ?? "failed")}</Td><Td className="text-xs">{stageLabel(e.stage)}</Td>
            </tr>
          ))}
        </Table>
      </details>
    </div>
  );
}

// ---------- why linked ----------
function reasonText(r: any, ruleSlug?: string): string {
  switch (r.kind) {
    case "shared_entity": {
      const v = r.entity.label ? (r.entity.type === "asn" ? `${r.entity.value} ${r.entity.label}` : r.entity.label) : r.entity.value;
      return `${r.strength === "strong" ? "same" : "shared"} ${TYPE_LABEL[r.entity.type] ?? r.entity.type} ${v}`;
    }
    case "target_overlap": return `${Math.round(r.similarity * 100)}% same targets`;
    case "timing": return "same machine timing";
    case "same_rule": return `same rule${ruleSlug ? ` ${ruleSlug}` : ""}`;
    case "correlation_key": return `same ${String(r.key).split(":")[0]}`;
    case "merged_from": return "merged in";
    case "split_from": return "split out";
    case "continuation_of": return "continues earlier campaign";
    default: return r.kind;
  }
}

export function WhyLinked({ incidentId, onChanged }: { incidentId: string; onChanged?: () => void }) {
  const can = useCan();
  const key = ["incident-links", incidentId];
  const q = useApi<any>(key, `/incidents/${incidentId}/links`);
  const open = useApi<any>(["incidents", "open"], can("incidents:write") ? "/incidents?open=true&limit=200" : null);
  const inv = [key, ["incident", incidentId], ["incident-graph", incidentId], ["incident-campaign", incidentId], ["incident-timeline", incidentId], ["incidents"]];
  const reject = useAct((v: { id: string; reason: string; blockEntity?: any }) => api(`/incident-links/${v.id}/reject`, { method: "POST", body: { reason: v.reason, blockEntity: v.blockEntity } }), inv);
  const split = useAct((v: { findingIds: string[]; reason: string }) => api(`/incidents/${incidentId}/split`, { method: "POST", body: v }), inv);
  const merge = useAct((v: { incidentIds: string[]; reason: string }) => api(`/incidents/${incidentId}/merge`, { method: "POST", body: v }), inv);
  const [mergeId, setMergeId] = React.useState("");
  const [mergeReason, setMergeReason] = React.useState("");
  const [blockFor, setBlockFor] = React.useState<Record<string, string>>({});
  React.useEffect(() => { if (reject.isSuccess || split.isSuccess || merge.isSuccess) onChanged?.(); }, [reject.isSuccess, split.isSuccess, merge.isSuccess, onChanged]);
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const items: any[] = q.data.items;
  const active = items.filter((l) => l.active);
  const canWrite = can("incidents:write");
  return (
    <div className="space-y-3 p-3">
      <ErrorBox error={reject.error ?? split.error ?? merge.error} />
      <ul className="space-y-2">
        {items.map((l) => {
          const shared = (l.reasons as any[]).filter((r) => r.kind === "shared_entity");
          return (
            <li key={l.id} className={cn("rounded-md border border-border p-2.5", !l.active && "opacity-60")}>
              <div className="flex flex-wrap items-center gap-2 text-[13px]">
                <Link2 className="size-3.5 text-muted" /><span className="font-medium">{l.findingTitle}</span><span className="mono text-[11px] text-muted">{l.ruleId}</span>
                <Tag>{l.decision.replace(/_/g, " ")}</Tag>{l.score != null && <Tag className="tabular-nums">score {Number(l.score).toFixed(2)}</Tag>}
                {!l.active && <Tag className="text-amber-600">{l.rejectedAt ? "rejected" : "moved"}</Tag>}
                <span className="ml-auto text-[11px] text-muted">{fmtTime(l.createdAt)} · {l.createdBy.startsWith("user:") ? "analyst" : l.createdBy}</span>
              </div>
              {(l.reasons as any[]).length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1">{(l.reasons as any[]).map((r, i) => (
                  <Tag key={i} className={cn("mono", r.strength === "strong" && "border-accent text-accent")}>{reasonText(r, l.ruleId)}{typeof r.weight === "number" ? ` +${r.weight}` : ""}</Tag>
                ))}</div>
              )}
              {canWrite && l.active && (l.decision === "attach" || l.decision === "bridge") && (
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  {can("knowledge:approve") && shared.length > 0 && (
                    <Select aria-label="Also mark as shared infrastructure" value={blockFor[l.id] ?? ""} onChange={(e) => setBlockFor({ ...blockFor, [l.id]: e.target.value })}>
                      <option value="">Don’t block anything</option>
                      {shared.map((r) => <option key={`${r.entity.type}:${r.entity.value}`} value={`${r.entity.type}\u0000${r.entity.value}`}>Never link on {TYPE_LABEL[r.entity.type] ?? r.entity.type} {String(r.entity.value).slice(0, 40)}</option>)}
                    </Select>
                  )}
                  <Button size="sm" loading={reject.isPending} onClick={() => {
                    const reason = prompt("Why is this detection not part of the campaign? (recorded in the audit log)");
                    if (!reason || reason.trim().length < 3) return;
                    const b = blockFor[l.id];
                    reject.mutate({ id: l.id, reason, blockEntity: b ? { type: b.split("\u0000")[0]!, value: b.split("\u0000")[1]! } : undefined });
                  }}><Unlink className="size-3.5" />Reject link</Button>
                </div>
              )}
              {canWrite && l.active && active.length > 1 && l.decision !== "attach" && l.decision !== "bridge" && (
                <Button className="mt-2" size="sm" variant="ghost" loading={split.isPending} onClick={() => {
                  const reason = prompt("Why should this detection be its own incident?");
                  if (reason && reason.trim().length >= 3) split.mutate({ findingIds: [l.findingId], reason });
                }}><Scissors className="size-3.5" />Split out</Button>
              )}
            </li>
          );
        })}
      </ul>
      {canWrite && (
        <form className="flex flex-wrap items-center gap-2 border-t border-border pt-3" onSubmit={(e) => { e.preventDefault(); if (mergeId && mergeReason.trim().length >= 3) merge.mutate({ incidentIds: [mergeId], reason: mergeReason }, { onSuccess: () => { setMergeId(""); setMergeReason(""); } }); }}>
          <GitMerge className="size-4 text-muted" />
          <Select aria-label="Incident to merge into this one" value={mergeId} onChange={(e) => setMergeId(e.target.value)}>
            <option value="">Merge another open incident into this one…</option>
            {(open.data?.items ?? []).filter((i: any) => i.id !== incidentId && !i.mergedInto).map((i: any) => <option key={i.id} value={i.id}>{i.caseId} · {String(i.title).slice(0, 60)}</option>)}
          </Select>
          <Input className="w-64" placeholder="Reason (required)" value={mergeReason} onChange={(e) => setMergeReason(e.target.value)} />
          <Button size="sm" disabled={!mergeId || mergeReason.trim().length < 3} loading={merge.isPending}>Merge</Button>
        </form>
      )}
      {q.data.decisions.length > 0 && (
        <details><summary className="cursor-pointer text-xs text-muted">Decision history ({q.data.decisions.length})</summary>
          <Table head={["Time", "Action", "By", "Reason", "Details"]}>
            {q.data.decisions.map((d: any) => (
              <tr key={d.id}><Td className="whitespace-nowrap text-xs text-muted">{fmtTime(d.createdAt)}</Td><Td className="mono text-xs">{d.action}</Td><Td className="text-xs">{d.actorType === "user" ? "analyst" : d.actorId}</Td><Td className="text-xs">{d.reason ?? "—"}</Td><Td className="mono max-w-md truncate text-[11px] text-muted">{JSON.stringify(d.details)}</Td></tr>
            ))}
          </Table>
        </details>
      )}
    </div>
  );
}
