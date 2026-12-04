import { createHash } from 'node:crypto';
import type { ResourceObservationPage } from '../src/telemetry-sample-types.js';
import { readResourceObservationDay } from './data.js';

const PAGE_SIZE = 20;
const DAY_MS = 86_400_000;

export class ResourceSampleQueryError extends Error {}
export class ResourceSampleRevisionError extends Error {}
export class ResourceSampleUnavailableError extends Error {}

function canonicalTime(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

export function readResourceSamplePage(
  root: string, query: Record<string, unknown>, nowMs: number,
): ResourceObservationPage {
  const { from, to, revision, page = '1' } = query;
  if (Object.keys(query).some(key => !['from', 'to', 'revision', 'page'].includes(key))
    || !canonicalTime(from) || !canonicalTime(to) || from.slice(0, 10) !== to.slice(0, 10)
    || from > to || Date.parse(to) > nowMs + 60_000
    // Allow the oldest day of a 30-day dashboard to remain inspectable past midnight.
    || Date.parse(from) < nowMs - 31 * DAY_MS
    || typeof page !== 'string' || !/^[1-9]\d{0,4}$/.test(page)
    || (revision !== undefined && (typeof revision !== 'string' || !/^[a-f0-9]{64}$/.test(revision)))) {
    throw new ResourceSampleQueryError();
  }
  const records = readResourceObservationDay(root, Date.parse(from), Date.parse(to));
  if (records === null) throw new ResourceSampleUnavailableError();
  const snapshot = createHash('sha256').update(JSON.stringify(records)).digest('hex');
  if (revision !== undefined && revision !== snapshot) throw new ResourceSampleRevisionError();
  const selected = Math.min(Number(page), Math.max(1, Math.ceil(records.length / PAGE_SIZE)));
  const start = (selected - 1) * PAGE_SIZE;
  return {
    from, to, page: selected, pageSize: PAGE_SIZE, total: records.length, revision: snapshot,
    records: records.slice(start, start + PAGE_SIZE),
  };
}
