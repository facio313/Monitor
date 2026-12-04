import { useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, getResourceSamples } from '../api';
import { localized } from '../dashboard-model';
import { observationBounds, resourceWindow, windowDays, type ResourceWindow } from '../resource-window';
import type { ResourceObservationPage } from '../telemetry-sample-types';
import type { DashboardPayload, MonitorLocale } from '../types';
import { formatDateTime } from '../utils';
import { Icon } from './Icon';
import { Pagination, resolvePagination } from './Pagination';
import './resource-window.css';

const rangeLabels = {
  '1h': ['1시간', '1 hour'], '24h': ['24시간', '24 hours'], '7d': ['7일', '7 days'], '30d': ['30일', '30 days'],
} as const;

interface WindowProps {
  data: DashboardPayload;
  locale: MonitorLocale;
  onUnauthorized: () => void;
  initiallyOpen?: boolean;
}

interface Inspection {
  report: ResourceWindow;
  start: string;
  end: string;
  day: string;
  at: string | null;
}

const sampleColumns = {
  resources: [
    ['cpuPercent', 'CPU (%)', 'CPU (%)'], ['memoryPercent', '메모리 (%)', 'Memory (%)'],
    ['temperatureC', '온도 (°C)', 'Temp (°C)'], ['load1', '1분 부하', '1m load'],
  ],
  io: [
    ['networkRxBytesPerSecond', '수신 (B/s)', 'Receive (B/s)'], ['networkTxBytesPerSecond', '송신 (B/s)', 'Transmit (B/s)'],
    ['diskReadBytesPerSecond', '디스크 읽기 (B/s)', 'Disk read (B/s)'], ['diskWriteBytesPerSecond', '디스크 쓰기 (B/s)', 'Disk write (B/s)'],
  ],
} as const;
type SampleGroup = keyof typeof sampleColumns;

function inspectionFor(report: ResourceWindow, at: string | null): Inspection | null {
  if (!report.start || !report.end) return null;
  return { report, start: report.start, end: report.end, day: (at ?? report.end).slice(0, 10), at };
}

function formatInterval(milliseconds: number, locale: MonitorLocale) {
  const [unit, scale] = milliseconds < 1_000 ? ['millisecond', 1] as const
    : milliseconds < 60_000 ? ['second', 1_000] as const
      : milliseconds < 3_600_000 ? ['minute', 60_000] as const : ['hour', 3_600_000] as const;
  return new Intl.NumberFormat(locale, { style: 'unit', unit, maximumFractionDigits: 1 }).format(milliseconds / scale);
}

function metricValue(value: number | null, unit: string) {
  return typeof value === 'number' && Number.isFinite(value) ? value.toFixed(unit ? 1 : 2) + unit : '—';
}

export function ResourceWindowEvidence(props: WindowProps) {
  return <WindowPanel key={props.data.range} {...props} />;
}

function WindowPanel({ data, locale, onUnauthorized, initiallyOpen = false }: WindowProps) {
  const live = useMemo(() => resourceWindow(data), [data]);
  // undefined keeps a direct raw view waiting for its first observation; null means closed.
  const [inspection, setInspection] = useState<Inspection | null | undefined>(() => initiallyOpen ? inspectionFor(live, null) ?? undefined : null);
  const [group, setGroup] = useState<SampleGroup>('resources');
  const report = inspection?.report ?? live;
  const rawHeading = useRef<HTMLHeadingElement>(null);
  const focusInspector = useRef(false);
  const t = (ko: string, en: string) => localized(locale, ko, en);
  const observedTime = (at: string) => formatDateTime(at, locale, 'shortOffset');
  const rangeLabel = rangeLabels[report.range][locale === 'ko' ? 0 : 1];
  const bounds = inspection && observationBounds(inspection.start, inspection.end, inspection.day, inspection.at);

  function inspect(at: string | null) {
    if (at) setGroup('resources');
    focusInspector.current = true;
    setInspection(inspectionFor(report, at));
  }

  useEffect(() => {
    if (inspection === undefined && live.start && live.end) setInspection(inspectionFor(live, null));
  }, [inspection, live]);

  const open = Boolean(inspection);
  useEffect(() => {
    if (inspection && focusInspector.current) {
      rawHeading.current?.focus();
      focusInspector.current = false;
    }
  }, [inspection]);

  return (
    <section id="resource-window-evidence" tabIndex={-1} className="resource-window" aria-labelledby="resource-window-title">
      <header className="resource-window-heading">
        <div>
          <h2 id="resource-window-title">{t('기간 자원 요약', 'Resource summary')}</h2>
          <p>{t(`${rangeLabel} · 표본 ${report.count.toLocaleString('ko-KR')}개`, `${rangeLabel} · ${report.count.toLocaleString('en-US')} samples`)}
            {report.end && <> · {t('마지막 관측', 'Last observed')} <time dateTime={report.end} title={report.end}>{observedTime(report.end)}</time></>}
          </p>
        </div>
        {report.start && report.end && <button type="button" className="resource-evidence-button" aria-controls="resource-sample-inspector" aria-expanded={open}
          onClick={() => open ? setInspection(null) : inspect(null)}>
          <Icon name="database" size={16} />{open ? t('원본 표본 닫기', 'Close samples') : t('원본 표본 보기', 'View raw samples')}
        </button>}
      </header>
      {report.start && report.end && <details className="observation-span">
        <summary>{t('실제 관측 구간', 'Observed time span')}</summary>
        <p><time dateTime={report.start}>{observedTime(report.start)}</time>
          {' – '}<time dateTime={report.end}>{observedTime(report.end)}</time></p>
        {report.longestInterval && <p>
          {t('표본 사이 최장 간격', 'Longest interval between samples')} <b>{formatInterval(report.longestInterval.durationMs, locale)}</b>
          {' · '}{observedTime(report.longestInterval.from)} – {observedTime(report.longestInterval.to)}
        </p>}
      </details>}
      {report.count === 0
        ? <p className="resource-window-empty">{t('선택한 기간에 수집된 자원 표본이 없습니다.', 'No resource samples were collected in this period.')}</p>
        : <div className="resource-window-metrics">
            {report.metrics.map(metric => {
              const label = locale === 'ko' ? metric.ko : metric.en;
              const peak = metricValue(metric.peakValue, metric.unit);
              return <article key={metric.field} id={`resource-metric-${metric.field}`} tabIndex={-1} className={`resource-metric metric-${metric.field}`}>
                <h3><Icon name={metric.icon} size={16} />{label}</h3>
                <dl>
                  <div className="resource-metric-latest"><dt>{t('마지막 표본', 'Last sample')}</dt><dd>{metricValue(metric.latestValue, metric.unit)}</dd></div>
                  <div><dt>{t('표본 평균', 'Sample mean')}{metric.validCount != null && metric.validCount < report.count &&
                    <small> ({t(`${metric.validCount}개`, `n=${metric.validCount}`)})</small>}</dt><dd>{metricValue(metric.averageValue, metric.unit)}</dd></div>
                  <div><dt>{t('최고', 'Peak')}</dt><dd>{metric.peakAt
                    ? <button type="button" className="resource-peak" title={observedTime(metric.peakAt)}
                        aria-label={t(`${label} 최고 ${peak}의 관측값 보기`, `Inspect ${label} peak of ${peak}`)} onClick={() => inspect(metric.peakAt)}>
                        {peak}<Icon name="chevron" size={13} />
                      </button>
                    : peak}</dd></div>
                </dl>
              </article>;
            })}
          </div>}
      <div id="resource-sample-inspector" hidden={!open}>
        {inspection && bounds && <div className="resource-inspector">
          <div className="resource-inspector-heading">
            <div>
              <h3 ref={rawHeading} tabIndex={-1}>{inspection.at ? t('최고값 시각의 표본', 'Samples at the peak time') : t('원본 자원 표본', 'Raw resource samples')}</h3>
              <p>{t('고정한 구간에서 검증된 측정값을 시각별로 표시합니다. —는 수집값이 없다는 뜻입니다.', 'Validated readings are grouped by observation time in this fixed window. A dash marks a missing value.')}</p>
            </div>
            <div className="resource-sample-controls">
              <label>{t('표시 지표', 'Sample metrics')}
                <select value={group} onChange={event => setGroup(event.target.value === 'io' ? 'io' : 'resources')}>
                  <option value="resources">{t('CPU·메모리·온도·부하', 'CPU, memory, temperature, load')}</option>
                  <option value="io">{t('네트워크·디스크 전송률', 'Network and disk rates')}</option>
                </select>
              </label>
              <label>{t('관측일 (UTC)', 'Observation date (UTC)')}
                <select value={inspection.day} onChange={event => setInspection({ ...inspection, day: event.target.value, at: null })}>
                  {windowDays(inspection.start, inspection.end).map(day => <option key={day}>{day}</option>)}
                </select>
              </label>
            </div>
          </div>
          {inspection.at && <button type="button" className="resource-evidence-button" onClick={() => {
            focusInspector.current = true;
            setInspection({ ...inspection, at: null });
          }}>
            {t('해당 날짜의 전체 표본 보기', 'Show all samples for this date')}
          </button>}
          <SampleTable key={`${bounds.from}/${bounds.to}`} {...bounds} group={group} locale={locale} onUnauthorized={onUnauthorized} />
        </div>}
      </div>
    </section>
  );
}

function SampleTable({ from, to, group, locale, onUnauthorized }: {
  from: string; to: string; group: SampleGroup; locale: MonitorLocale; onUnauthorized: () => void;
}) {
  const t = (ko: string, en: string) => localized(locale, ko, en);
  const [query, setQuery] = useState<{ page: number; revision?: string }>({ page: 1 });
  const [result, setResult] = useState<ResourceObservationPage | null>(null);
  const [failure, setFailure] = useState<'changed' | 'rate' | 'read' | null>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setFailure(null);
    getResourceSamples(from, to, query.page, query.revision, controller.signal)
      .then(page => { if (!controller.signal.aborted) setResult(page); })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === 401) { onUnauthorized(); return; }
        setFailure(error instanceof ApiError && error.code === 'TELEMETRY_SAMPLES_CHANGED' ? 'changed'
          : error instanceof ApiError && error.status === 429 ? 'rate' : 'read');
        setResult(null);
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [from, to, query, onUnauthorized]);

  if (failure) {
    const message = failure === 'changed'
      ? t('보관 중인 표본이 변경되었습니다. 첫 페이지에서 다시 읽어 주세요.', 'The retained samples changed. Reload them from the first page.')
      : failure === 'rate'
        ? t('조회가 많습니다. 잠시 후 다시 시도해 주세요.', 'Too many queries. Try again shortly.')
        : t('표본을 불러올 수 없습니다.', 'The samples could not be loaded.');
    return <div className="resource-sample-error" role="alert">{message}
      <button type="button" className="resource-evidence-button" onClick={() => setQuery(failure === 'changed' ? { page: 1 } : { ...query })}>{t('다시 읽기', 'Reload samples')}</button>
    </div>;
  }
  return <div aria-busy={loading}>
    {loading && <p role="status" className="resource-window-empty">{t('표본을 읽는 중…', 'Reading samples…')}</p>}
    {result && (result.total === 0
      ? <p className="resource-window-empty">{t('이 구간에 보관 중인 표본이 없습니다.', 'No retained samples in this interval.')}</p>
      : <>
          <div className="resource-sample-scroll" role="region" aria-label={t('관측 표본 표', 'Observation table')} tabIndex={0}>
            <table>
              <caption className="sr-only">{t('원본 자원 표본, 최신순', 'Raw resource samples, newest first')}</caption>
              <thead><tr>
                <th scope="col">{t('시각 (UTC)', 'Time (UTC)')}</th>
                {sampleColumns[group].map(([field, ko, en]) => <th key={field} scope="col">{t(ko, en)}</th>)}
              </tr></thead>
              <tbody>{result.records.map((sample, index) => <tr key={`${sample.timestamp}-${index}`}>
                <th scope="row"><time dateTime={sample.timestamp} title={sample.timestamp}>{sample.timestamp.slice(11, 23)}</time></th>
                {sampleColumns[group].map(([field]) => <td key={field}>{sample[field] ?? '—'}</td>)}
              </tr>)}</tbody>
            </table>
          </div>
          <Pagination model={resolvePagination(result.total, result.pageSize, result.page)} locale={locale}
            ariaLabel={t('원본 표본 페이지', 'Raw sample pages')} itemLabel={t('개 표본', 'samples')}
            onPageChange={page => setQuery({ page, revision: result.revision })} />
        </>)}
  </div>;
}
