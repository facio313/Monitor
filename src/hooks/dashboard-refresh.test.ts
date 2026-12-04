import { afterEach, describe, expect, it, vi } from 'vitest';
import { createDashboardRequest, isRefreshCadence, scheduleDashboardRefresh } from './dashboard-refresh';

function deferredReply() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((done) => { resolve = done; });
  return { promise, resolve };
}

function payload(range: string, marker = 1) {
  return Response.json({ range, marker });
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('dashboard refresh', () => {
  it('shares one request and preserves the last good snapshot and timestamp on failure', async () => {
    const first = deferredReply();
    const fetch = vi.fn().mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce(Response.json({ message: 'Temporarily unavailable' }, { status: 503 }))
      .mockResolvedValueOnce(payload('1h', 2));
    vi.stubGlobal('fetch', fetch);
    const publish = vi.fn();
    const request = createDashboardRequest('1h', publish, vi.fn());

    const pending = request.refresh();
    expect(request.refresh()).toBe(pending);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0][0]).toBe('/monitor/api/dashboard?range=1h');
    first.resolve(payload('1h'));
    await pending;
    const firstSnapshot = publish.mock.lastCall?.[0];
    expect(firstSnapshot).toMatchObject({ data: { range: '1h', marker: 1 }, refreshing: false, error: null });

    await request.refresh();
    expect(publish.mock.lastCall?.[0]).toEqual({ ...firstSnapshot, error: 'Temporarily unavailable' });
    await request.refresh();
    expect(publish.mock.lastCall?.[0]).toMatchObject({ data: { marker: 2 }, refreshing: false, error: null });
  });

  it.each(['success', 'unauthorized'])('ignores a late %s from a canceled range', async (outcome) => {
    const old = deferredReply();
    vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(old.promise).mockResolvedValueOnce(payload('7d')));
    const publish = vi.fn();
    const unauthorized = vi.fn();
    const previous = createDashboardRequest('1h', publish, unauthorized);
    const pending = previous.refresh();
    previous.cancel();
    const next = createDashboardRequest('7d', publish, unauthorized);
    await next.refresh();
    const publishedCount = publish.mock.calls.length;
    old.resolve(outcome === 'success' ? payload('1h') : Response.json({}, { status: 401 }));
    await pending;
    expect(publish).toHaveBeenCalledTimes(publishedCount);
    expect(publish.mock.lastCall?.[0]).toMatchObject({ range: '7d', data: { range: '7d' } });
    expect(unauthorized).not.toHaveBeenCalled();
  });

  it('rejects mismatched ranges and forwards an active session expiry', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(payload('1h')).mockResolvedValueOnce(Response.json({}, { status: 401 })));
    const publish = vi.fn();
    const unauthorized = vi.fn();
    const request = createDashboardRequest('30d', publish, unauthorized);
    await request.refresh();
    expect(publish.mock.lastCall?.[0]).toMatchObject({ data: null, lastUpdated: null, refreshing: false, error: expect.stringContaining('range') });
    await request.refresh();
    expect(unauthorized).toHaveBeenCalledOnce();
  });

  it('releases a timed-out request for retry and ignores its eventual result', async () => {
    vi.useFakeTimers();
    const slow = deferredReply();
    const fetch = vi.fn().mockReturnValueOnce(slow.promise).mockResolvedValueOnce(payload('24h', 2));
    vi.stubGlobal('fetch', fetch);
    const publish = vi.fn();
    const request = createDashboardRequest('24h', publish, vi.fn());
    const pending = request.refresh();
    vi.advanceTimersByTime(30_000);
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    expect(publish.mock.lastCall?.[0]).toMatchObject({ error: expect.stringContaining('timed out'), refreshing: false });
    await request.refresh();
    slow.resolve(payload('24h', 1));
    await pending;
    expect(publish.mock.lastCall?.[0]).toMatchObject({ data: { marker: 2 }, error: null });
  });

  it('applies the selected interval only while visible and leaves manual refresh available', async () => {
    vi.useFakeTimers();
    const page = Object.assign(new EventTarget(), { visibilityState: 'visible' });
    vi.stubGlobal('document', page);
    const fetch = vi.fn().mockImplementation(async () => payload('1h'));
    vi.stubGlobal('fetch', fetch);
    const request = createDashboardRequest('1h', vi.fn(), vi.fn());
    await request.refresh();
    const stop = scheduleDashboardRefresh(request, '30s');
    await vi.advanceTimersByTimeAsync(29_999);
    expect(fetch).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetch).toHaveBeenCalledTimes(2);

    page.visibilityState = 'hidden';
    page.dispatchEvent(new Event('visibilitychange'));
    await vi.advanceTimersByTimeAsync(120_000);
    expect(fetch).toHaveBeenCalledTimes(2);
    page.visibilityState = 'visible';
    page.dispatchEvent(new Event('visibilitychange'));
    await request.refresh();
    expect(fetch).toHaveBeenCalledTimes(3);

    stop?.();
    scheduleDashboardRefresh(request, 'manual');
    await vi.advanceTimersByTimeAsync(300_000);
    page.dispatchEvent(new Event('visibilitychange'));
    expect(fetch).toHaveBeenCalledTimes(3);
    await request.refresh();
    expect(fetch).toHaveBeenCalledTimes(4);
  });

  it('accepts only supported persisted refresh cadences', () => {
    for (const value of ['manual', '30s', '1m', '5m']) expect(isRefreshCadence(value)).toBe(true);
    for (const value of [null, '100', 'constructor', 'toString', {}]) expect(isRefreshCadence(value)).toBe(false);
  });
});
