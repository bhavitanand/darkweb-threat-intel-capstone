import { describe, expect, it } from 'vitest';
import { forecastRows, shortDate, timelineRows } from './analytics';
import { languageName } from './lib';
import { parseRoute } from './store';

describe('analytics helpers', () => {
  it('writes a date without letting a time zone move it', () => {
    expect(shortDate('2026-12-05')).toBe('5 Dec');
    expect(shortDate('soon')).toBe('soon');
  });

  it('splits each day into serious and other', () => {
    expect(timelineRows([{ date: '2026-12-01', critical: 1, high: 2, medium: 3, low: 4, total: 10 }]))
      .toEqual([{ date: '2026-12-01', serious: 3, other: 7 }]);
  });

  it('joins the expected line to the last counted day', () => {
    const rows = forecastRows({
      available: true, method: 'm', typical_error_per_day: 1, baseline_error_per_day: 1, direction: 'steady', last_7_days: 2, next_7_days: 2,
      history: [{ date: '2026-12-01', count: 2 }], forecast: [{ date: '2026-12-02', count: 3 }],
    });
    expect(rows).toEqual([{ date: '2026-12-01', count: 2, expected: 2 }, { date: '2026-12-02', expected: 3 }]);
  });

  it('routes to the trends page and names languages', () => {
    expect(parseRoute('#/trends')).toEqual({ name: 'trends' });
    expect(parseRoute('#/analytics')).toEqual({ name: 'trends' });
    expect(languageName('ru')).toBe('Russian');
    expect(languageName('xx')).toBe('XX');
  });
});
