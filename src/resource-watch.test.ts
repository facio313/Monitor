import { describe, expect, it } from 'vitest';
import { DEFAULT_WATCH_LIMITS, parseWatchLimits, resourceWatchReadings } from './resource-watch';

const now = '2026-10-01T00:00:00Z';
const current = {
  generatedAt: now, stale: false, latestObservedAt: now, disksObservedAt: now,
  latest: { cpuPercent: 0, memoryPercent: 79.99, temperatureC: -3 },
  disks: [{ mount: '/', usedPercent: 12 }, { mount: '/data', usedPercent: 85 }, { mount: '/other', usedPercent: null }],
};

describe('personal resource watch limits', () => {
  it('preserves a valid custom limit across storage round trips and repairs only invalid fields', () => {
    const limits = { cpu: 0, memory: 100, disk: 30, temperature: -12 };
    expect(parseWatchLimits(JSON.stringify(limits))).toEqual(limits);
    expect(parseWatchLimits(JSON.stringify({ cpu: 101, memory: '70', disk: 12.4, temperature: -12 })))
      .toEqual({ ...DEFAULT_WATCH_LIMITS, temperature: -12 });
    for (const raw of [null, 'not JSON', 'null', '[]', '0']) {
      expect(parseWatchLimits(raw)).toEqual(DEFAULT_WATCH_LIMITS);
    }
  });

  it('includes exact limits, uses observed percent on the fullest volume, and retains partial coverage', () => {
    const readings = resourceWatchReadings(current, { cpu: 0, memory: 80, disk: 85, temperature: -2 });
    expect(readings.map(({ key, value, state }) => [key, value, state])).toEqual([
      ['cpu', 0, 'reached'], ['memory', 79.99, 'below'], ['disk', 85, 'reached'], ['temperature', -3, 'below'],
    ]);
    expect(readings[2]).toMatchObject({ mount: '/data', missingVolumes: 1 });
    expect(resourceWatchReadings(current, { ...DEFAULT_WATCH_LIMITS, disk: 86 })[2].state).toBe('below');
  });

  it('keeps numeric last-known values visible without evaluating them as current', () => {
    const delayed = resourceWatchReadings({ ...current, stale: true }, DEFAULT_WATCH_LIMITS);
    expect(delayed.every(({ state }) => state === 'stale')).toBe(true);
    expect(delayed[2]).toMatchObject({ value: 85, mount: '/data' });
    const diskObservation = '2026-09-30T23:59:00Z';
    const snapshot = { ...current, disksObservedAt: diskObservation, staleAfterMs: 60_000 };
    expect(resourceWatchReadings(snapshot, DEFAULT_WATCH_LIMITS)[2].state).toBe('reached');
    expect(resourceWatchReadings({ ...snapshot, staleAfterMs: 59_999 }, DEFAULT_WATCH_LIMITS)[2].state).toBe('stale');
    for (const disksObservedAt of [null, undefined, 'bad date']) {
      const readings = resourceWatchReadings({ ...current, disksObservedAt }, DEFAULT_WATCH_LIMITS);
      expect(readings[2]).toMatchObject({ state: 'undated', value: 85 });
      expect(readings[0].state).toBe('below');
    }
  });

  it('never converts missing or unusable readings into threshold verdicts', () => {
    const corrupted = {
      ...current, latest: { cpuPercent: NaN, memoryPercent: null, temperatureC: 251 },
      disks: [{ mount: '/', usedPercent: -1 }],
    };
    for (const data of [null, corrupted]) {
      expect(resourceWatchReadings(data, DEFAULT_WATCH_LIMITS)
        .every(({ value, state }) => value === null && state === 'unavailable')).toBe(true);
    }
  });
});
