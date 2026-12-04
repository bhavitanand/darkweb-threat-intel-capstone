import type { ForecastReady, TimelineDay } from './types';

/** "2026-12-05" -> "5 Dec". Parsed by hand so a time zone can never move it to the day before. */
export function shortDate(iso: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return m ? `${Number(m[3])} ${months[Number(m[2]) - 1] ?? m[2]}` : iso;
}

export function timelineRows(days: TimelineDay[]) {
  return days.map((d) => ({ date: d.date, serious: d.critical + d.high, other: d.medium + d.low }));
}

/** One series for what was counted and one for what is expected, joined at the last counted day. */
export function forecastRows(f: ForecastReady): { date: string; count?: number; expected?: number }[] {
  const past: { date: string; count?: number; expected?: number }[] = f.history.slice(-28).map((d) => ({ date: d.date, count: d.count }));
  const last = past[past.length - 1];
  if (last) last.expected = last.count;
  return [...past, ...f.forecast.map((d) => ({ date: d.date, expected: d.count }))];
}
