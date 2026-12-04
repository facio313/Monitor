import { RANGE_MILLISECONDS } from './dashboard-model';
import type { MonitorLocale, TimeRange } from './types';

export function timeChartPoints<T extends { timestamp: string | null }>(series: readonly T[]) {
  return series.flatMap((point) => {
    const observedMs = point.timestamp ? Date.parse(point.timestamp) : NaN;
    return Number.isFinite(observedMs) ? [{ ...point, observedMs }] : [];
  });
}

const TICK_STEP_MS: Record<TimeRange, number> = {
  '1h': 15 * 60_000,
  '24h': 6 * 60 * 60_000,
  '7d': 24 * 60 * 60_000,
  '30d': 5 * 24 * 60 * 60_000,
};

export function chartTimeAxis(range: TimeRange, generatedAt: string, lastSampleMs: number | undefined) {
  const generatedMs = Date.parse(generatedAt);
  const end = Number.isFinite(generatedMs) ? generatedMs : lastSampleMs ?? 0;
  const start = end - RANGE_MILLISECONDS[range];
  // The API accepts samples up to a minute ahead of its own clock.
  const domain: [number, number] = [start, Math.max(end, lastSampleMs ?? end)];
  const step = TICK_STEP_MS[range];
  const ticks: number[] = [];
  for (let time = Math.ceil(start / step) * step; time <= end; time += step) ticks.push(time);
  return { domain, ticks };
}

export function chartTimeLabels(range: TimeRange, locale: MonitorLocale) {
  const language = locale === 'ko' ? 'ko-KR' : 'en-US';
  const showDay = range === '7d' || range === '30d';
  const tick = new Intl.DateTimeFormat(language, showDay
    ? { month: 'short', day: 'numeric' } : { hour: '2-digit', minute: '2-digit' });
  const tooltip = new Intl.DateTimeFormat(language, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
    timeZoneName: 'shortOffset',
  });
  return {
    tick: (value: number) => tick.format(value),
    tooltip: (value: unknown) => typeof value === 'number' && Number.isFinite(value) ? tooltip.format(value) : '—',
  };
}
