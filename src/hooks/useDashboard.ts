import { useCallback, useEffect, useMemo, useState } from 'react';
import type { TimeRange } from '../types';
import {
  CADENCE_STORAGE_KEY, createDashboardRequest, isRefreshCadence, scheduleDashboardRefresh,
  type DashboardSnapshot, type RefreshCadence,
} from './dashboard-refresh';

export interface DashboardState extends Omit<DashboardSnapshot, 'range'> {
  initialLoading: boolean;
  refresh: () => Promise<void>;
  cadence: RefreshCadence;
  setCadence: (next: RefreshCadence) => void;
}

function readCadence(): RefreshCadence {
  try {
    const stored = window.localStorage.getItem(CADENCE_STORAGE_KEY);
    if (isRefreshCadence(stored)) return stored;
  } catch {
    // Browser storage may be unavailable. The in-memory preference still works.
  }
  return '1m';
}

export function useDashboard(range: TimeRange, onUnauthorized: () => void): DashboardState {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [cadence, setCurrentCadence] = useState<RefreshCadence>(readCadence);
  const request = useMemo(() => createDashboardRequest(range, setSnapshot, onUnauthorized), [range, onUnauthorized]);

  const setCadence = useCallback((next: RefreshCadence) => {
    setCurrentCadence(next);
    try {
      window.localStorage.setItem(CADENCE_STORAGE_KEY, next);
    } catch {
      // Keep the selected cadence for this session when storage is unavailable.
    }
  }, []);

  useEffect(() => {
    void request.refresh();
    return request.cancel;
  }, [request]);
  useEffect(() => scheduleDashboardRefresh(request, cadence), [request, cadence]);

  const current = snapshot?.range === range ? snapshot : null;
  return {
    data: current?.data ?? null,
    error: current?.error ?? null,
    lastUpdated: current?.lastUpdated ?? null,
    initialLoading: !current || (!current.data && current.refreshing),
    refreshing: current?.refreshing ?? true,
    refresh: request.refresh,
    cadence,
    setCadence,
  };
}
