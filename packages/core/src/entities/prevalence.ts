/**
 * Entity prevalence: share of a tenant's distinct actors seen with an entity over a rolling window.
 * Actor key = principal when the event has one, else source IP. A UA fingerprint used by 60 % of actors, a NAT IP
 * shared by hundreds of principals or a CDN netblock is "common" and must not link unrelated activity (Phase 3).
 */
export const PREVALENCE_WINDOW_DAYS = 7;
/** Below this many actors in the window, prevalence is not meaningful yet (cold start). */
export const PREVALENCE_MIN_ACTORS = 20;

export interface Prevalence { distinctActors: number; totalActors: number; ratio: number | null; state: "cold" | "ok"; windowDays: number; computedAt: string }

export function prevalence(distinctActors: number, totalActors: number, now = new Date()): Prevalence {
  const ok = totalActors >= PREVALENCE_MIN_ACTORS;
  const ratio = ok && totalActors > 0 ? Math.min(1, Math.round((distinctActors / totalActors) * 10_000) / 10_000) : null;
  return { distinctActors, totalActors, ratio, state: ok ? "ok" : "cold", windowDays: PREVALENCE_WINDOW_DAYS, computedAt: now.toISOString() };
}
