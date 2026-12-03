"use client";
import Link from "next/link";
import * as React from "react";
import { AlertTriangle, ArrowRight, Globe, ShieldOff } from "lucide-react";
import { useApi } from "@/lib/api";
import { cn, fmtTime } from "@/lib/utils";
import { Card, ErrorBox, Loading, Tag } from "@/components/ui";

const GOAL: Record<string, string> = {
  iam_admin: "administer the account", secret_read: "read secrets", read_data: "read data", write_data: "change data", key_admin: "use encryption keys",
  logging_admin: "change logging", network_admin: "change firewalls", compute_exec: "run code", credential_create: "create credentials", impersonate: "act as",
};
const EDGE: Record<string, string> = { impersonate: "can act as", member_of: "member of", create_credentials: "can create keys for", grant: "can" };
export const short = (k: string) => {
  const s = k.replace(/^\/\/[^/]+\//, "").split("/").pop() ?? k;
  return s.length > 48 ? `${s.slice(0, 46)}…` : s;
};

/** One attack path as a readable chain: start → hop → … → target, with achieved hops marked. */
export function PathChain({ p }: { p: any }) {
  return (
    <div className="rounded-md border border-border p-2.5">
      <div className="mb-1.5 flex flex-wrap items-center gap-1.5 text-[13px]">
        <span className="font-medium">{short(p.start)}</span><span className="text-muted">could</span><b>{GOAL[p.goal] ?? p.goal}</b>
        {p.target.kind !== "account" && <><span className="text-muted">on</span><span className="mono">{p.target.name}</span></>}
        <span className="text-[11px] text-muted">({p.target.kind.replace(/_/g, " ")})</span>
        {p.uncertain ? <Tag className="text-amber-600">uncertain</Tag> : <Tag className="text-emerald-600">per configuration</Tag>}
      </div>
      <ol className="flex flex-wrap items-center gap-1 text-[11.5px]">
        <li className="mono rounded bg-panel-2 px-1.5 py-0.5">{short(p.start)}</li>
        {p.hops.map((h: any, i: number) => {
          const done = p.achievedHops !== undefined && i < p.achievedHops;
          const isNext = p.next && p.next.hopIndex === i;
          return (
            <React.Fragment key={i}>
              <li className={cn("flex items-center gap-0.5 text-muted", isNext && "font-semibold text-orange-600 dark:text-orange-400")} title={`${h.via}${h.uncertain ? " (uncertain)" : ""}`}>
                <ArrowRight className="size-3" />{EDGE[h.edge] ?? h.edge}{h.capability && h.edge === "grant" ? ` ${GOAL[h.capability] ?? h.capability}` : ""}
                {h.uncertain && <AlertTriangle className="size-3 text-amber-500" aria-label="uncertain" />}
              </li>
              <li className={cn("mono rounded px-1.5 py-0.5", done ? "bg-red-500/15 text-red-700 dark:text-red-300" : "bg-panel-2")} title={h.to}>{done ? "✓ " : ""}{short(h.to)}</li>
            </React.Fragment>
          );
        })}
      </ol>
      {p.next && (
        <div className="mt-2 rounded border border-orange-500/30 bg-orange-500/5 p-2 text-xs">
          <div><b>Next plausible stage:</b> {p.next.stageLabel} — hop {p.next.hopIndex + 1} ({p.next.control.cuts})</div>
          <div className="mt-0.5"><ShieldOff className="mr-1 inline size-3.5" /><b>{p.next.control.title}:</b> {p.next.control.action}</div>
        </div>
      )}
      {p.achievedHops !== undefined && !p.next && <div className="mt-1.5 text-xs text-red-600 dark:text-red-400">This incident already shows these identities using this kind of access (matched by identity and capability, not necessarily this exact resource).</div>}
      {p.asOf && <div className="mt-1 text-[11px] text-muted">{p.basis}</div>}
    </div>
  );
}

/** Incident tab: what the campaign's identities could reach next, and what to cut. */
export function IncidentAttackPaths({ incidentId }: { incidentId: string }) {
  const q = useApi<any>(["incident-exposure", incidentId], `/incidents/${incidentId}/exposure`);
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data;
  if (!d.snapshots.length) return <p className="p-6 text-center text-sm text-muted">No configuration inventory yet. Turn on <b>Inventory</b> for a cloud connection under <Link className="text-accent underline" href="/connections">Connections</Link> to see what this incident’s identities could reach.</p>;
  return (
    <div className="space-y-3 p-3">
      <p className="text-xs text-muted">Computed from collected configuration ({d.snapshots.map((s: any) => `${s.provider} ${s.account} as of ${fmtTime(s.asOf)}`).join("; ")}). Paths show what the identities seen in this incident <b>could</b> reach — not what happened. Red hops match activity already seen in this incident (by identity, resource or capability).</p>
      {d.matchedIdentities.length === 0 && <p className="text-sm text-muted">None of this incident’s identities ({d.identities.length ? d.identities.join(", ") : "none"}) appear in the inventory.</p>}
      {d.nextSteps.length > 0 && (
        <Card title="Preventive controls (cut the next hop)">
          <ul className="space-y-1.5 text-[13px]">{d.nextSteps.map((n: any, i: number) => (
            <li key={i} className="flex flex-wrap items-baseline gap-2"><Tag>{n.stageLabel}</Tag><b>{n.control.title}</b><span>{n.control.action}</span><span className="text-[11px] text-muted">cuts {n.paths} path{n.paths > 1 ? "s" : ""}{n.certain ? "" : " · uncertain"}</span></li>
          ))}</ul>
          <p className="mt-2 text-[11px] text-muted">Vigil never changes your cloud. A person applies these.</p>
        </Card>
      )}
      <div className="space-y-2">{d.paths.map((p: any, i: number) => <PathChain key={i} p={p} />)}</div>
      {d.snapshots.some((s: any) => s.warnings.length) && (
        <details><summary className="cursor-pointer text-xs text-muted">Inventory limitations</summary>
          <ul className="mt-1 list-disc pl-5 text-xs text-muted">{d.snapshots.flatMap((s: any) => s.warnings).map((w: string, i: number) => <li key={i}>{w}</li>)}</ul>
        </details>
      )}
    </div>
  );
}

export function PublicExposures({ items }: { items: any[] }) {
  if (!items.length) return <p className="text-sm text-muted">No public exposure found.</p>;
  return <ul className="space-y-1 text-[13px]">{items.map((e, i) => <li key={i} className="flex items-center gap-2"><Globe className="size-4 text-red-500" /><span className="mono">{e.name}</span><span className="text-muted">{e.detail}</span></li>)}</ul>;
}
