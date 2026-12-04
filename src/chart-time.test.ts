import { describe, expect, it } from 'vitest';
import { chartTimeAxis, chartTimeLabels, timeChartPoints } from './chart-time';

describe('telemetry time axis', () => {
  it('positions readings by actual elapsed time and retains simultaneous readings, zero and null', () => {
    const base = Date.parse('2026-11-01T05:30:00Z');
    const samples = [
      { timestamp: null, value: 10 }, { timestamp: 'bad', value: 44 },
      ...[0, 60_000, 3_600_000, 3_600_000].map((offset, i) => ({
        timestamp: new Date(base + offset).toISOString(), value: [91, 0, null, 99][i],
      })),
    ];
    const points = timeChartPoints(samples);
    expect(points.map(({ observedMs }) => observedMs - base)).toEqual([0, 60_000, 3_600_000, 3_600_000]);
    expect(points.map(({ value }) => value)).toEqual([91, 0, null, 99]);
  });

  it('anchors the full requested window with a nonzero domain for a single observation', () => {
    const now = '2026-04-04T06:00:00Z';
    const ms = Date.parse(now);
    const month = chartTimeAxis('30d', now, ms);
    expect(month.domain).toEqual([ms - 30 * 86_400_000, ms]);
    expect(month.ticks.every((tick) => tick >= month.domain[0] && tick <= ms)).toBe(true);
    const hour = chartTimeAxis('1h', now, ms + 30_000);
    expect(hour.domain).toEqual([ms - 3_600_000, ms + 30_000]);
    expect(hour.ticks.slice(1).every((tick, i) => tick - hour.ticks[i] === 15 * 60_000)).toBe(true);
  });

  it('includes the UTC offset when repeated local times occur during daylight saving changes', () => {
    const original = process.env.TZ;
    try {
      process.env.TZ = 'America/New_York';
      const labels = chartTimeLabels('1h', 'en');
      const early = Date.parse('2026-11-01T01:30:00-04:00');
      const late = Date.parse('2026-11-01T01:30:00-05:00');
      expect(labels.tick(early)).toBe(labels.tick(late));
      expect(labels.tooltip(early)).toContain('GMT-4');
      expect(labels.tooltip(late)).toContain('GMT-5');
    } finally {
      if (original === undefined) delete process.env.TZ;
      else process.env.TZ = original;
    }
  });
});
