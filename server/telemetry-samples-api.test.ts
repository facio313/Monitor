import { mkdirSync, mkdtempSync, realpathSync, rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import { ApplicationSecurityState } from './application-security-state.js';

const now = Date.parse('2026-11-30T10:10:00Z');
const edgeSecret = 'fixture-edge-secret-at-least-32-bytes';
const roots: string[] = [];
const route = '/monitor/api/telemetry-samples';
const from = '2026-11-30T10:00:00.000Z';
const to = '2026-11-30T10:06:30.000Z';

function fixture(ssoEnabled = false) {
  const root = mkdtempSync(join(realpathSync(tmpdir()), 'monitor-resource-evidence-'));
  roots.push(root);
  mkdirSync(join(root, 'history'));
  const security = new ApplicationSecurityState(root, { now: () => now });
  const app = createApp({
    dataDir: root, securityStateDir: root, authStateFile: join(root, 'auth-state.json'),
    password: 'telemetry sample test password', sessionSecret: 'fixture-session-secret-at-least-32-bytes',
    now: () => now, ssoEnabled, edgeSecret, applicationSecurityState: security,
  });
  return { app, root, security };
}

async function localSession(app: ReturnType<typeof createApp>) {
  const login = await request(app).post('/monitor/api/auth/login').send({ password: 'telemetry sample test password' }).expect(200);
  return login.headers['set-cookie'];
}

afterEach(() => roots.splice(0).forEach(root => rmSync(root, { recursive: true, force: true })));

describe('resource observation pages', () => {
  it('serves every retained observation beyond chart decimation with normalized values and stable pages', async () => {
    const { root, app } = fixture();
    const history = join(root, 'history', '2026-11-30.jsonl');
    const records = Array.from({ length: 391 }, (_, i) => ({
      timestamp: new Date(Date.parse(from) + i * 1_000).toISOString(),
      cpuPercent: i === 135 ? 100 : i % 25,
      temperatureC: 60, load1: 0, command: 'private-fixture', networkRxBytesPerSecond: 0, diskReadBytesPerSecond: 23.51,
    }));
    // Two distinct observations sharing a timestamp are retained in file order.
    const lines = [...records, { ...records[370], cpuPercent: 3.57 }].map(record => JSON.stringify(record));
    writeFileSync(history, lines.join('\n'));
    writeFileSync(join(root, 'current.json'), JSON.stringify({ latest: { timestamp: to, cpuPercent: 42, memoryPercent: 57.61 } }));
    const cookie = await localSession(app);
    const dashboard = (await request(app).get('/monitor/api/dashboard?range=1h').set('Cookie', cookie).expect(200)).body;
    expect(dashboard.series).toHaveLength(360);
    expect(dashboard.telemetrySummary.sampleCount).toBe(392);
    expect(dashboard.telemetrySummary.validSamples).toEqual({ cpuPercent: 392, temperatureC: 392, load1: 392, memoryPercent: 1 });
    const read = (page: number, revision?: string) => request(app).get(route).set('Cookie', cookie)
      .query({ from, to, page, ...(revision ? { revision } : {}) });
    const first = (await read(1).expect('Cache-Control', 'no-store').expect(200)).body;
    expect(first.records).toHaveLength(20);
    expect(first.total).toBe(dashboard.telemetrySummary.sampleCount);
    expect(first.records[0]).toEqual({
      timestamp: to, cpuPercent: 42, memoryPercent: 57.61, temperatureC: 60, load1: 0,
      networkRxBytesPerSecond: 0, networkTxBytesPerSecond: null, diskReadBytesPerSecond: 23.51, diskWriteBytesPerSecond: null,
    });
    expect(JSON.stringify(first)).not.toContain('private-fixture');
    // An append beyond the inspected time does not shift the two equal timestamps.
    writeFileSync(history, [...lines, JSON.stringify({ timestamp: '2026-11-30T10:06:31Z', cpuPercent: 88 })].join('\n'));
    const second = (await read(2, first.revision).expect(200)).body;
    expect(second.records.slice(0, 2).map((r: { cpuPercent: number }) => r.cpuPercent)).toEqual([20, 3.57]);
    expect(second.records[0].memoryPercent).toBeNull();
    const last = (await read(20, first.revision).expect(200)).body;
    expect(last.records.at(-1).timestamp).toBe(from);
    writeFileSync(history, lines.map((line, index) => index === 1
      ? JSON.stringify({ ...JSON.parse(line), networkRxBytesPerSecond: 123 }) : line).join('\n'));
    expect((await read(2, first.revision).expect(409)).body.code).toBe('TELEMETRY_SAMPLES_CHANGED');
    writeFileSync(history, lines.slice(50).join('\n'));
    expect((await read(2, first.revision).expect(409)).body.code).toBe('TELEMETRY_SAMPLES_CHANGED');
  });

  it('authenticates before validating date bounds, pages and unknown parameters', async () => {
    const { app, root } = fixture();
    await request(app).get(route).expect(401);
    const cookie = await localSession(app);
    for (const query of [
      { from: '2026-11-30', to }, { from, to: from.replace('11-30', '12-01') },
      { from: to, to: from }, { from, to, page: '0' }, { from, to, revision: 'invalid' },
      { from, to, file: 'current.json' }, { from, to: '2026-11-30T10:11:01.000Z' },
      { from: '2026-01-01T10:00:00.000Z', to: '2026-01-01T10:10:00.000Z' },
    ]) {
      await request(app).get(route).query(query).set('Cookie', cookie).expect(400);
    }
    expect((await request(app).get(route).query({ from, to }).set('Cookie', cookie).expect(200)).body.records).toEqual([]);
    const history = join(root, 'history', '2026-11-30.jsonl');
    writeFileSync(history, '');
    truncateSync(history, 8 * 1024 * 1024 + 1);
    const unreadable = await request(app).get(route).query({ from, to }).set('Cookie', cookie).expect(503);
    expect(unreadable.body.code).toBe('TELEMETRY_SAMPLES_UNAVAILABLE');
  });

  it('requires an entitled SSO identity or an edge-authenticated dashboard read key', async () => {
    const { app, security } = fixture(true);
    const query = { from, to };
    const identity = {
      'Remote-User': 'sample-operator', 'Remote-Email': 'operator@example.test',
      'Remote-Groups': 'user,portfolio-v2,access-monitor',
    };
    await request(app).get(route).query(query).set(identity).expect(401);
    await request(app).get(route).query(query).set({ ...identity, 'X-Portfolio-Edge-Secret': edgeSecret }).expect(200);
    const expiresAt = new Date(now + 3_600_000).toISOString();
    const dashboardKey = await security.issueApiKey({ name: 'Resources', scopes: ['dashboard:read'], expiresAt });
    const logKey = await security.issueApiKey({ name: 'Logs', scopes: ['logs:read'], expiresAt });
    const headers = (token: string) => ({ Authorization: `Bearer ${token}`, 'X-Portfolio-Edge-Secret': edgeSecret });
    await request(app).get(route).query(query).set(headers(logKey.token)).expect(403);
    await request(app).get(route).query(query).set(headers(dashboardKey.token)).expect(200);
  });
});
