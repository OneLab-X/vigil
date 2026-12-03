"use client";
import * as React from "react";
import { Check, CheckCircle2, ClipboardCopy, Clock, ListChecks, Plus, RefreshCw, ShieldCheck, Terminal, XCircle } from "lucide-react";
import { api, useAct, useApi } from "@/lib/api";
import { cn, fmtTime } from "@/lib/utils";
import { useCan } from "@/components/shell";
import { Button, ErrorBox, Input, Loading, Status, Tag, Textarea } from "@/components/ui";

const SOURCE: Record<string, string> = { playbook: "playbook", exposure: "attack path", ai: "AI proposal", analyst: "analyst" };
const VERIFY: Record<string, string> = { no_activity: "no further activity from the targets for an hour", inventory_absent: "a fresh inventory no longer shows the permission", public_absent: "a fresh inventory no longer shows public access", manual: "the note you record" };

function CopyBlock({ label, command }: { label: string; command: string }) {
  const [done, setDone] = React.useState(false);
  return (
    <div className="rounded-md border border-border">
      <div className="flex items-center justify-between gap-2 border-b border-border bg-panel-2 px-2 py-1 text-[11px] text-muted">
        <span className="flex items-center gap-1"><Terminal className="size-3" />{label}</span>
        <button className="flex items-center gap-1 hover:text-fg" onClick={() => { void navigator.clipboard?.writeText(command); setDone(true); setTimeout(() => setDone(false), 1500); }} aria-label="Copy command">
          {done ? <Check className="size-3" /> : <ClipboardCopy className="size-3" />}{done ? "copied" : "copy"}
        </button>
      </div>
      <pre className="mono overflow-x-auto whitespace-pre p-2 text-[11.5px]">{command}</pre>
    </div>
  );
}

function StepCard({ s, planStatus, inv, evLink }: { s: any; planStatus: string; inv: any[]; evLink: (id?: string | null) => React.ReactNode }) {
  const can = useCan();
  const [editing, setEditing] = React.useState(false);
  const [title, setTitle] = React.useState(s.title);
  const patch = useAct((body: any) => api(`/response-steps/${s.id}`, { method: "PATCH", body }), inv);
  const done = useAct((note: string) => api(`/response-steps/${s.id}/done`, { method: "POST", body: { note } }), inv);
  const verify = useAct(() => api(`/response-steps/${s.id}/verify`, { method: "POST" }), inv);
  const draft = planStatus === "draft", approved = planStatus === "approved";
  const overdue = approved && s.status === "accepted" && s.dueAt && new Date(s.dueAt) < new Date();
  return (
    <li className={cn("rounded-md border border-border p-3", s.status === "rejected" && "opacity-50")}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
            <span className="mono">#{s.seq}</span><Tag>{SOURCE[s.source] ?? s.source}</Tag>{s.playbookId && <span className="mono">{s.playbookId}</span>}
            <span>owner: {s.ownerRole}</span>{s.edited && <Tag>edited</Tag>}
            {s.dueAt && <span className={cn("flex items-center gap-0.5", overdue && "font-semibold text-red-600")}><Clock className="size-3" />due {fmtTime(s.dueAt)}{overdue ? " (overdue)" : ""}</span>}
          </div>
          {editing ? (
            <form className="mt-1 flex gap-1" onSubmit={(e) => { e.preventDefault(); patch.mutate({ title }, { onSuccess: () => setEditing(false) }); }}>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} /><Button size="sm">Save</Button>
            </form>
          ) : <h4 className="mt-0.5 text-[14px] font-medium">{s.title}</h4>}
        </div>
        <Status value={s.status} />
      </div>
      <p className="mt-1 text-[13px]">{s.why}</p>
      {s.targets.length > 0 && <div className="mt-1.5 flex flex-wrap gap-1">{s.targets.slice(0, 20).map((t: string) => <Tag key={t} className="mono whitespace-normal break-all">{t}</Tag>)}{s.targets.length > 20 && <Tag>+{s.targets.length - 20}</Tag>}</div>}
      <p className="mt-2 text-[12.5px] text-muted">{s.instructions}</p>
      {s.commands.length > 0 && (
        <div className="mt-2 space-y-1.5">
          <p className="text-[11px] font-medium text-amber-700 dark:text-amber-300">Run these yourself after review — Vigil never executes commands. Fill in &lt;PLACEHOLDERS&gt; first.</p>
          {s.commands.map((c: any, i: number) => <CopyBlock key={i} label={`${c.provider.toUpperCase()} · ${c.label}`} command={c.command} />)}
        </div>
      )}
      <details className="mt-2 text-xs"><summary className="cursor-pointer text-muted">Risk, rollback and verification</summary>
        <dl className="mt-1 grid grid-cols-[90px_minmax(0,1fr)] gap-y-1">
          <dt className="text-muted">Risk</dt><dd>{s.risk}</dd><dt className="text-muted">Rollback</dt><dd>{s.rollback}</dd>
          <dt className="text-muted">Verified by</dt><dd>{VERIFY[s.verify.kind] ?? s.verify.kind}</dd>
        </dl>
      </details>
      {s.evidenceEventIds.length > 0 && <div className="mt-1 flex flex-wrap items-center gap-1 text-[11px] text-muted">Evidence: {s.evidenceEventIds.map((e: string) => <span key={e}>{evLink(e)}</span>)}</div>}
      {s.doneAt && <p className="mt-2 text-xs">Done {fmtTime(s.doneAt)}{s.doneNote ? ` — “${s.doneNote}”` : ""}</p>}
      {s.verification && s.verification.state !== undefined && (
        <p className={cn("mt-1 text-xs", s.status === "verified" ? "text-emerald-600 dark:text-emerald-400" : s.status === "verification_failed" ? "text-red-600 dark:text-red-400" : "text-muted")}>
          {s.status === "verified" ? <CheckCircle2 className="mr-1 inline size-3.5" /> : s.status === "verification_failed" ? <XCircle className="mr-1 inline size-3.5" /> : <RefreshCw className="mr-1 inline size-3.5" />}
          Verification: {s.verification.state}{s.verification.waiting_for ? ` — waiting for ${s.verification.waiting_for}` : ""}{s.verification.events_since ? ` — ${s.verification.events_since.length} event(s) since` : ""}
        </p>
      )}
      {can("response:write") && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {draft && s.status !== "accepted" && <Button size="sm" onClick={() => patch.mutate({ status: "accepted" })}><Check className="size-3.5" />Accept</Button>}
          {draft && s.status !== "rejected" && <Button size="sm" variant="ghost" onClick={() => patch.mutate({ status: "rejected" })}>Reject</Button>}
          {draft && !editing && <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>Edit</Button>}
          {approved && (s.status === "accepted" || s.status === "verification_failed") && <Button size="sm" variant="primary" loading={done.isPending} onClick={() => { const n = prompt("What did you do? (recorded in the audit log)"); if (n && n.trim().length >= 3) done.mutate(n.trim()); }}>Mark done</Button>}
          {approved && s.status === "done" && <Button size="sm" loading={verify.isPending} onClick={() => verify.mutate(undefined as any)}><RefreshCw className="size-3.5" />Verify now</Button>}
        </div>
      )}
      <ErrorBox error={patch.error ?? done.error ?? verify.error} />
    </li>
  );
}

/** Incident tab: generate → review / edit → submit → approve (two-person for critical) → people act → Vigil verifies. */
export function ResponsePanel({ incidentId, evLink }: { incidentId: string; evLink: (id?: string | null) => React.ReactNode }) {
  const can = useCan();
  const key = ["response-plan", incidentId];
  const q = useApi<any>(key, `/incidents/${incidentId}/response-plan`, { refetchInterval: 15_000 });
  const inv = [key, ["incident", incidentId]];
  const gen = useAct(() => api(`/incidents/${incidentId}/response-plan`, { method: "POST" }), inv);
  const submit = useAct((id: string) => api(`/response-plans/${id}/submit`, { method: "POST" }), inv);
  const decide = useAct((v: { id: string; decision: string; comment?: string }) => api(`/response-plans/${v.id}/decision`, { method: "POST", body: { decision: v.decision, comment: v.comment } }), inv);
  const add = useAct((v: { id: string; title: string; why: string; instructions: string }) => api(`/response-plans/${v.id}/steps`, { method: "POST", body: v }), inv);
  const [adding, setAdding] = React.useState({ title: "", why: "", instructions: "" });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const { plan, steps, approvals, history } = q.data;
  const err = gen.error ?? submit.error ?? decide.error ?? add.error;
  if (!plan) return (
    <div className="p-6 text-center text-sm">
      <ListChecks className="mx-auto mb-2 size-6 text-muted" />
      <p className="text-muted">No response plan yet. Vigil drafts one from playbooks, the attack paths this incident could take and the AI recommendations. People review, approve and carry it out; Vigil verifies.</p>
      {can("response:write") && <Button className="mt-3" variant="primary" loading={gen.isPending} onClick={() => gen.mutate(undefined as any)}>Draft response plan</Button>}
      <ErrorBox error={err} />
    </div>
  );
  const accepted = steps.filter((s: any) => s.status !== "rejected" && s.status !== "proposed");
  const verified = accepted.filter((s: any) => s.status === "verified").length;
  return (
    <div className="space-y-3 p-3">
      <ErrorBox error={err} />
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border p-3">
        <div className="text-[13px]">
          <div className="flex flex-wrap items-center gap-2"><b>Response plan v{plan.version}</b><Status value={plan.status} /><span className="text-xs text-muted">{accepted.length} steps · {verified} verified</span></div>
          <div className="mt-0.5 text-xs text-muted">
            {plan.requiredApprovals > 1 ? "Two-person rule: two different approvers, not the submitter. " : "One approver (admin or owner). "}
            {approvals.length > 0 && <>Decisions: {approvals.map((a: any) => `${a.name} ${a.decision}${a.comment ? ` (“${a.comment}”)` : ""}`).join("; ")}</>}
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {can("response:write") && ["draft", "rejected", "superseded"].includes(plan.status) && <Button size="sm" loading={gen.isPending} onClick={() => gen.mutate(undefined as any)}><RefreshCw className="size-3.5" />Regenerate</Button>}
          {can("response:write") && plan.status === "draft" && <Button size="sm" variant="primary" loading={submit.isPending} onClick={() => submit.mutate(plan.id)}>Submit for approval</Button>}
          {can("response:approve") && plan.status === "pending_approval" && <>
            <Button size="sm" variant="primary" loading={decide.isPending} onClick={() => decide.mutate({ id: plan.id, decision: "approved", comment: prompt("Comment (optional)") ?? undefined })}><ShieldCheck className="size-3.5" />Approve</Button>
            <Button size="sm" loading={decide.isPending} onClick={() => { const c = prompt("Why reject?"); if (c) decide.mutate({ id: plan.id, decision: "rejected", comment: c }); }}>Reject</Button>
          </>}
        </div>
      </div>
      <ul className="space-y-2">{steps.map((s: any) => <StepCard key={s.id} s={s} planStatus={plan.status} inv={inv} evLink={evLink} />)}</ul>
      {can("response:write") && plan.status === "draft" && (
        <form className="space-y-1.5 rounded-md border border-dashed border-border p-3" onSubmit={(e) => { e.preventDefault(); add.mutate({ id: plan.id, ...adding }, { onSuccess: () => setAdding({ title: "", why: "", instructions: "" }) }); }}>
          <div className="flex items-center gap-1 text-xs font-medium"><Plus className="size-3.5" />Add your own step</div>
          <Input placeholder="Title" value={adding.title} onChange={(e) => setAdding({ ...adding, title: e.target.value })} required minLength={3} />
          <Input placeholder="Why" value={adding.why} onChange={(e) => setAdding({ ...adding, why: e.target.value })} required minLength={3} />
          <Textarea rows={2} placeholder="Instructions" value={adding.instructions} onChange={(e) => setAdding({ ...adding, instructions: e.target.value })} required minLength={3} />
          <Button size="sm" loading={add.isPending}>Add step</Button>
        </form>
      )}
      {history.length > 1 && <p className="text-[11px] text-muted">Earlier versions: {history.filter((p: any) => p.id !== plan.id).map((p: any) => `v${p.version} ${p.status}`).join(", ")}</p>}
    </div>
  );
}
