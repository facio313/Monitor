import { monitorSnapshotIsStale } from './dashboard-model';
import { RESOURCE_THRESHOLDS } from './operational-thresholds';
import type { DashboardPayload, DiskUsage, TelemetrySample } from './types';

export const WATCH_METRICS = [
  { key: 'cpu', ko: 'CPU 사용률', en: 'CPU usage', unit: '%', min: 0, max: 100, page: 'resources', anchor: 'resource-metric-cpuPercent' },
  { key: 'memory', ko: '메모리 사용률', en: 'Memory usage', unit: '%', min: 0, max: 100, page: 'resources', anchor: 'resource-metric-memoryPercent' },
  { key: 'disk', ko: '볼륨 최대 사용률', en: 'Fullest volume', unit: '%', min: 0, max: 100, page: 'storage', anchor: 'system-storage' },
  { key: 'temperature', ko: '기기 온도', en: 'Device temperature', unit: '°C', min: -100, max: 250, page: 'resources', anchor: 'resource-metric-temperatureC' },
] as const;

type WatchKey = typeof WATCH_METRICS[number]['key'];
export type WatchLimits = Record<WatchKey, number>;

export const DEFAULT_WATCH_LIMITS: Readonly<WatchLimits> = {
  cpu: RESOURCE_THRESHOLDS.cpu.caution,
  memory: RESOURCE_THRESHOLDS.memory.caution,
  disk: RESOURCE_THRESHOLDS.disk.caution,
  temperature: RESOURCE_THRESHOLDS.temperature.caution,
};

export function parseWatchLimits(raw: string | null): WatchLimits {
  const limits = { ...DEFAULT_WATCH_LIMITS };
  if (!raw) return limits;
  let saved: unknown;
  try {
    saved = JSON.parse(raw);
  } catch {
    return limits;
  }
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return limits;
  for (const metric of WATCH_METRICS) {
    const value: unknown = Reflect.get(saved, metric.key);
    if (typeof value === 'number' && Number.isInteger(value) && value >= metric.min && value <= metric.max) {
      limits[metric.key] = value;
    }
  }
  return limits;
}

type WatchSnapshot = Pick<DashboardPayload, 'stale' | 'staleAfterMs' | 'generatedAt' | 'latestObservedAt' | 'disksObservedAt'> & {
  latest: Pick<TelemetrySample, 'cpuPercent' | 'memoryPercent' | 'temperatureC'> | null;
  disks: ReadonlyArray<Pick<DiskUsage, 'mount' | 'usedPercent'>>;
};

export type WatchState = 'reached' | 'below' | 'stale' | 'undated' | 'unavailable';

export function resourceWatchReadings(data: WatchSnapshot | null, limits: WatchLimits) {
  let fullest: { mount: string; used: number } | null = null;
  let observedVolumes = 0;
  for (const disk of data?.disks ?? []) {
    const used = disk.usedPercent;
    if (used === null || !Number.isFinite(used) || used < 0 || used > 100) continue;
    observedVolumes++;
    if (!fullest || used > fullest.used) fullest = { mount: disk.mount, used };
  }
  const values = {
    cpu: data?.latest?.cpuPercent,
    memory: data?.latest?.memoryPercent,
    disk: fullest?.used,
    temperature: data?.latest?.temperatureC,
  };
  return WATCH_METRICS.map((metric) => {
    const reading = values[metric.key];
    const value = typeof reading === 'number' && Number.isFinite(reading)
      && reading >= metric.min && reading <= metric.max ? reading : null;
    const limit = limits[metric.key];
    let state: WatchState = 'unavailable';
    const observedAt = metric.key === 'disk' ? data?.disksObservedAt : data?.latestObservedAt;
    if (value !== null && data) {
      const observedMs = observedAt ? Date.parse(observedAt) : Number.NaN;
      if (!Number.isFinite(observedMs)) state = 'undated';
      else if (monitorSnapshotIsStale(data.stale, observedMs, Date.parse(data.generatedAt), data.staleAfterMs)) state = 'stale';
      else state = value >= limit ? 'reached' : 'below';
    }
    return {
      ...metric, limit, value, state,
      mount: metric.key === 'disk' && value !== null ? fullest?.mount : null,
      missingVolumes: metric.key === 'disk' ? (data?.disks.length ?? 0) - observedVolumes : 0,
    };
  });
}
