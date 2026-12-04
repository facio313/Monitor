import type { DashboardPayload, TelemetrySample } from './types';

const METRICS = [
  { field: 'cpuPercent', average: 'cpuAveragePercent', peak: 'cpuPeakPercent', ko: 'CPU 사용률', en: 'CPU usage', unit: '%', icon: 'cpu' },
  { field: 'memoryPercent', average: 'memoryAveragePercent', peak: 'memoryPeakPercent', ko: '메모리 사용률', en: 'Memory usage', unit: '%', icon: 'memory' },
  { field: 'temperatureC', average: 'temperatureAverageC', peak: 'temperaturePeakC', ko: '온도', en: 'Temperature', unit: '°C', icon: 'temperature' },
  { field: 'load1', average: 'load1Average', peak: 'load1Peak', ko: '1분 부하', en: '1-minute load', unit: '', icon: 'activity' },
] as const;

function sampleTime(sample?: TelemetrySample): string | null {
  const ms = sample?.timestamp ? Date.parse(sample.timestamp) : NaN;
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

export function resourceWindow(data: Pick<DashboardPayload, 'range' | 'series' | 'telemetrySummary'>) {
  const last = data.series.at(-1);
  return {
    range: data.range,
    count: data.telemetrySummary.sampleCount,
    longestInterval: data.telemetrySummary.longestInterval ?? null,
    start: sampleTime(data.series[0]),
    end: sampleTime(last),
    metrics: METRICS.map(metric => {
      const peak = data.telemetrySummary[metric.peak];
      // The chart series preserves extrema and the first/last observed timestamps.
      const peakSample = peak == null ? undefined : data.series.find(sample => sample[metric.field] === peak);
      return {
        ...metric, latestValue: last?.[metric.field] ?? null, averageValue: data.telemetrySummary[metric.average],
        validCount: data.telemetrySummary.validSamples?.[metric.field],
        peakValue: peak, peakAt: sampleTime(peakSample),
      };
    }),
  };
}

export type ResourceWindow = ReturnType<typeof resourceWindow>;

export function windowDays(start: string, end: string): string[] {
  const first = Date.parse(start.slice(0, 10) + 'T00:00:00Z');
  const last = Date.parse(end.slice(0, 10) + 'T00:00:00Z');
  const days: string[] = [];
  for (let day = last; day >= first; day -= 86_400_000) {
    days.push(new Date(day).toISOString().slice(0, 10));
  }
  return days;
}

export function observationBounds(start: string, end: string, day: string, at: string | null) {
  if (at !== null) return { from: at, to: at };
  return {
    from: day === start.slice(0, 10) ? start : day + 'T00:00:00.000Z',
    to: day === end.slice(0, 10) ? end : day + 'T23:59:59.999Z',
  };
}
