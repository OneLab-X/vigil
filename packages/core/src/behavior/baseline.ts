/**
 * Robust per-tenant baselines for behavioural features: median and MAD (median absolute deviation) over recent
 * actor-window observations. A rule condition `z_gte` compares an observed value with its baseline as a robust
 * z-score; while a baseline has fewer than MIN_BASELINE_SAMPLES observations it is "cold" and the condition's static
 * `fallback` threshold is used instead.
 */
export const MIN_BASELINE_SAMPLES = 50;
export const BASELINE_WINDOW_DAYS = 14;
/** Max observations kept per (scope, feature, window bucket); chosen deterministically by actor-key hash order. */
export const MAX_OBSERVATIONS_PER_BUCKET = 200;

export interface Baseline { median: number; mad: number; samples: number }

export function robustZ(value: number, b: Baseline): number {
  // MAD of 0 (all-equal history) would make any deviation infinite; floor the scale.
  const scale = Math.max(1.4826 * b.mad, Math.abs(b.median) * 0.05, 1e-3);
  return Math.round(((value - b.median) / scale) * 1000) / 1000;
}

export function baselineFrom(values: number[]): Baseline | null {
  if (!values.length) return null;
  const s = [...values].sort((a, b) => a - b);
  const med = (xs: number[]) => (xs.length % 2 ? xs[xs.length >> 1]! : (xs[(xs.length >> 1) - 1]! + xs[xs.length >> 1]!) / 2);
  const m = med(s);
  const dev = s.map((v) => Math.abs(v - m)).sort((a, b) => a - b);
  return { median: m, mad: med(dev), samples: values.length };
}
