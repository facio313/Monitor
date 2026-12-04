import { localized, monitorPathForPage, OVERVIEW_VIEWS, overviewViewHref, type OverviewView } from '../dashboard-model';
import type { DashboardPayload, MonitorDetailPage, MonitorLocale, TimeRange } from '../types';
import { formatRate, formatUptime } from '../utils';
import { Icon, type IconName } from './Icon';

const views: Record<OverviewView, { ko: string; en: string; icon: IconName }> = {
  summary: { ko: '운영 요약', en: 'Summary', icon: 'activity' },
  instruments: { ko: '전체 계기', en: 'Instruments', icon: 'cpu' },
  samples: { ko: '원본 표본', en: 'Raw samples', icon: 'database' },
};

export function OverviewNavigation({ locale, range, view, onChange }: {
  locale: MonitorLocale;
  range: TimeRange;
  view: OverviewView;
  onChange: (view: OverviewView) => void;
}) {
  return <nav className="overview-navigation" aria-label={localized(locale, '개요 보기 방식', 'Overview views')}>
    {OVERVIEW_VIEWS.map((key) => <a key={key} href={overviewViewHref(key, range)}
      aria-current={key === view ? 'page' : undefined}
      onClick={(event) => {
        if (event.button || event.ctrlKey || event.shiftKey || event.altKey || event.metaKey) return;
        event.preventDefault();
        onChange(key);
      }}>
      <Icon name={views[key].icon} size={16} />{views[key][locale]}
    </a>)}
  </nav>;
}

export function OverviewReadings({ data, locale, range, onOpen }: {
  data: DashboardPayload;
  locale: MonitorLocale;
  range: TimeRange;
  onOpen: (page: MonitorDetailPage, anchor?: string) => void;
}) {
  const t = (ko: string, en: string) => localized(locale, ko, en);
  const sample = data.latest;
  const cores = data.host.logicalCpuCount;
  const readings: { page: MonitorDetailPage; label: string; icon: IconName; value: string; detail: string }[] = [
    { page: 'resources', label: t('1분 평균 부하', '1-minute load'), icon: 'cpu',
      value: sample?.load1 == null ? '—' : sample.load1.toFixed(2),
      detail: cores == null ? t('논리 CPU 미확인', 'CPU count unknown') : t(`논리 CPU ${cores}개`, `${cores} logical CPUs`) },
    { page: 'network', label: t('네트워크 수신', 'Network receive'), icon: 'network',
      value: formatRate(sample?.networkRxBytesPerSecond),
      detail: t(`송신 ${formatRate(sample?.networkTxBytesPerSecond)}`, `Send ${formatRate(sample?.networkTxBytesPerSecond)}`) },
    { page: 'storage', label: t('디스크 읽기', 'Disk read'), icon: 'drive',
      value: formatRate(sample?.diskReadBytesPerSecond),
      detail: t(`쓰기 ${formatRate(sample?.diskWriteBytesPerSecond)}`, `Write ${formatRate(sample?.diskWriteBytesPerSecond)}`) },
    { page: 'reliability', label: t('가동 시간', 'Uptime'), icon: 'clock',
      value: data.host.uptimeSeconds == null ? '—' : formatUptime(data.host.uptimeSeconds),
      detail: t('최근 부팅 이후', 'Since last boot') },
  ];
  return <section className="host-readings" aria-labelledby="host-readings-title">
    <h2 id="host-readings-title">{data.stale ? t('마지막 호스트 측정값', 'Last known host readings') : t('호스트 측정값', 'Host readings')}</h2>
    <div className="host-readings-grid">{readings.map((reading) => (
      <a key={reading.page} href={`${monitorPathForPage(reading.page)}?range=${range}#system-${reading.page}`}
        onClick={(event) => {
          if (event.button || event.ctrlKey || event.shiftKey || event.altKey || event.metaKey) return;
          event.preventDefault();
          onOpen(reading.page, `system-${reading.page}`);
        }}>
        <span><Icon name={reading.icon} size={15} />{reading.label}</span>
        <strong>{reading.value}</strong>
        <small>{reading.detail}</small>
      </a>
    ))}</div>
  </section>;
}
