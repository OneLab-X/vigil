"use client";
import Link from "next/link";
import * as React from "react";
import { useApi } from "@/lib/api";
import { fmtTime } from "@/lib/utils";
import { Card, ErrorBox, Loading, PageHeader, Status, Table, Tag, Td } from "@/components/ui";
import { PathChain, PublicExposures, short } from "@/components/exposure";

export default function Exposure() {
  const q = useApi<any>(["exposure"], "/exposure", { refetchInterval: 60_000 });
  return (
    <>
      <PageHeader title="Exposure" description="What identities in your clouds could reach, computed from read-only configuration inventory. Configuration, not activity — no AI." />
      <ErrorBox error={q.error} />
      {q.isLoading ? <Loading /> : (
        <div className="space-y-4">
          <Card title="Inventory sources" pad={false}>
            <Table head={["Connection", "Provider", "Inventory", "Last run", "Result"]} empty="No connections.">
              {q.data.connections.map((c: any) => (
                <tr key={c.id}>
                  <Td>{c.name}</Td><Td className="uppercase text-xs">{c.provider}</Td>
                  <Td>{c.inventoryEnabled ? <Tag className="text-emerald-600">on</Tag> : <Link href="/connections" className="text-xs text-accent underline">turn on</Link>}</Td>
                  <Td className="text-xs text-muted">{c.lastRun ? fmtTime(c.lastRun.collected_at) : "—"}</Td>
                  <Td className="text-xs">{c.lastRun ? <><Status value={c.lastRun.status} />{c.lastRun.error && <span className="ml-1 text-red-600">{String(c.lastRun.error).slice(0, 120)}</span>}</> : "—"}</Td>
                </tr>
              ))}
            </Table>
          </Card>
          {q.data.accounts.length === 0 && <p className="text-sm text-muted">No inventory collected yet.</p>}
          {q.data.accounts.map((a: any) => (
            <div key={a.connectionId} className="space-y-3">
              <h2 className="text-sm font-semibold">{a.provider.toUpperCase()} · <span className="mono">{a.account}</span> <span className="text-xs font-normal text-muted">as of {fmtTime(a.asOf)} · {a.counts.assets} assets · {a.counts.grants} grants · {a.counts.trusts} trusts</span></h2>
              <div className="grid gap-3 lg:grid-cols-2">
                <Card title="Public exposure"><PublicExposures items={a.publicExposures} /></Card>
                <Card title={`Who can administer the account (${a.accountAdmins.length})`}>
                  <ul className="space-y-1 text-[13px]">{a.accountAdmins.map((x: any, i: number) => (
                    <li key={i} className="flex flex-wrap items-center gap-1.5"><span className="mono">{short(x.start)}</span>{x.hops > 1 ? <Tag className="text-orange-600">indirect · {x.hops} hops</Tag> : <Tag>direct</Tag>}{x.uncertain && <Tag className="text-amber-600">uncertain</Tag>}<span className="text-[11px] text-muted">{x.via.join(" → ")}</span></li>
                  ))}</ul>
                </Card>
              </div>
              <Card title={`Who can read secrets (${a.secretReaders.length})`}>
                <ul className="space-y-1 text-[13px]">{a.secretReaders.map((x: any, i: number) => <li key={i} className="flex flex-wrap items-center gap-1.5"><span className="mono">{short(x.start)}</span><span className="text-muted">→</span><span className="mono">{x.target.name}</span>{x.hops > 1 && <Tag className="text-orange-600">{x.hops} hops</Tag>}{x.uncertain && <Tag className="text-amber-600">uncertain</Tag>}</li>)}</ul>
              </Card>
              {a.indirectPaths.length > 0 && <Card title="Indirect paths (privilege escalation through impersonation, groups or key creation)"><div className="space-y-2">{a.indirectPaths.map((p: any, i: number) => <PathChain key={i} p={p} />)}</div></Card>}
              {a.warnings.length > 0 && <details><summary className="cursor-pointer text-xs text-muted">Inventory limitations ({a.warnings.length})</summary><ul className="mt-1 list-disc pl-5 text-xs text-muted">{a.warnings.map((w: string, i: number) => <li key={i}>{w}</li>)}</ul></details>}
            </div>
          ))}
        </div>
      )}
    </>
  );
}
