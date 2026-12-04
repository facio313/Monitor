import { ApiError, getDashboard } from '../api';
import type { DashboardPayload, TimeRange } from '../types';

export const refreshPeriods = { '30s': 30_000, '1m': 60_000, '5m': 300_000 } as const;
export type RefreshCadence = keyof typeof refreshPeriods | 'manual';
export const CADENCE_STORAGE_KEY = 'monitor.dashboard.refresh.v1';

export function isRefreshCadence(value: unknown): value is RefreshCadence {
  return value === 'manual' || (typeof value === 'string' && Object.hasOwn(refreshPeriods, value));
}

export interface DashboardSnapshot {
  range: TimeRange;
  data: DashboardPayload | null;
  error: string | null;
  refreshing: boolean;
  lastUpdated: Date | null;
}

// Each range owns its last successful snapshot and at most one active request.
export function createDashboardRequest(range: TimeRange, publish: (snapshot: DashboardSnapshot) => void, onUnauthorized: () => void) {
  let data: DashboardPayload | null = null;
  let error: string | null = null;
  let lastUpdated: Date | null = null;
  let lastAttempt = 0;
  let active: AbortController | null = null;
  let pending: Promise<void> | null = null;
  let deadline: ReturnType<typeof setTimeout> | undefined;

  function cancel() {
    clearTimeout(deadline);
    active?.abort();
    active = null;
    pending = null;
  }

  function refresh(): Promise<void> {
    if (pending) return pending;
    const controller = new AbortController();
    active = controller;
    lastAttempt = Date.now();
    publish({ range, data, error, lastUpdated, refreshing: true });
    deadline = setTimeout(() => {
      cancel();
      error = 'The dashboard request timed out.';
      publish({ range, data, error, lastUpdated, refreshing: false });
    }, 30_000);

    pending = getDashboard(range, controller.signal).then((payload) => {
      if (controller.signal.aborted) return;
      if (payload.range !== range) throw new Error('The dashboard returned an unexpected time range.');
      data = payload;
      lastUpdated = new Date();
      error = null;
    }).catch((reason: unknown) => {
      if (controller.signal.aborted) return;
      if (reason instanceof ApiError && reason.status === 401) {
        onUnauthorized();
        return;
      }
      error = reason instanceof Error ? reason.message : 'Telemetry is temporarily unavailable.';
    }).finally(() => {
      if (active !== controller) return;
      clearTimeout(deadline);
      active = null;
      pending = null;
      publish({ range, data, error, lastUpdated, refreshing: false });
    });
    return pending;
  }

  return { refresh, cancel, lastAttemptAt: () => lastAttempt };
}

export function scheduleDashboardRefresh(request: ReturnType<typeof createDashboardRequest>, cadence: RefreshCadence) {
  if (cadence === 'manual') return;
  const period = refreshPeriods[cadence];
  let timer: ReturnType<typeof setTimeout> | undefined;

  function schedule() {
    clearTimeout(timer);
    if (document.visibilityState !== 'visible') return;
    const elapsed = Date.now() - request.lastAttemptAt();
    const due = elapsed >= period || elapsed < 0;
    if (due) void request.refresh();
    timer = setTimeout(schedule, due ? period : period - elapsed);
  }

  schedule();
  document.addEventListener('visibilitychange', schedule);
  return () => {
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', schedule);
  };
}
