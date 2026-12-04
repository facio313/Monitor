import { useEffect, useMemo, useState } from 'react';
import { snapshotExpiresAt } from '../dashboard-model';
import type { DashboardPayload } from '../types';

/** Age a paused or disconnected monitor from the observation time on the server. */
export function useSnapshotAge(snapshot: DashboardPayload | null, receivedAt: Date | null): DashboardPayload | null {
  const [now, setNow] = useState(Date.now);
  const received = receivedAt?.getTime() ?? 0;
  const sampleExpiry = snapshot ? snapshotExpiresAt(snapshot, received) : 0;
  const serviceExpiry = snapshot?.containerCollection.status === 'fresh' ? snapshotExpiresAt({
    generatedAt: snapshot.generatedAt,
    staleAfterMs: snapshot.staleAfterMs,
    latestObservedAt: snapshot.containerCollection.observedAt,
  }, received) : 0;

  useEffect(() => {
    let timer: number | undefined;
    function update() {
      window.clearTimeout(timer);
      const current = Date.now();
      setNow(current);
      const next = Math.min(...[sampleExpiry, serviceExpiry].filter((time) => time >= current));
      if (Number.isFinite(next)) {
        timer = window.setTimeout(update, Math.min(2_147_483_647, next - current + 1));
      }
    }
    update();
    document.addEventListener('visibilitychange', update);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', update);
    };
  }, [sampleExpiry, serviceExpiry]);

  return useMemo(() => {
    if (!snapshot) return null;
    const clock = Math.max(now, received);
    const stale = snapshot.stale || clock > sampleExpiry;
    const servicesExpired = snapshot.containerCollection.status === 'fresh' && clock > serviceExpiry;
    if (stale === snapshot.stale && !servicesExpired) return snapshot;
    return {
      ...snapshot,
      stale,
      containerCollection: servicesExpired
        ? { ...snapshot.containerCollection, status: 'last-known' }
        : snapshot.containerCollection,
    };
  }, [now, received, sampleExpiry, serviceExpiry, snapshot]);
}
