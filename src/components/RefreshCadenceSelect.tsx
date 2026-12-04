import { isRefreshCadence, type RefreshCadence } from '../hooks/dashboard-refresh';
import type { MonitorLocale } from '../types';

const LABELS: Record<RefreshCadence, Record<MonitorLocale, string>> = {
  '30s': { ko: '30초', en: '30 seconds' },
  '1m': { ko: '1분', en: '1 minute' },
  '5m': { ko: '5분', en: '5 minutes' },
  manual: { ko: '수동', en: 'Manual' },
};

export function refreshCadenceLabel(cadence: RefreshCadence, locale: MonitorLocale): string {
  if (cadence === 'manual') return locale === 'ko' ? '수동 갱신' : 'Manual refresh';
  const duration = LABELS[cadence][locale];
  return locale === 'ko' ? `${duration}마다 자동 갱신` : `Refresh every ${duration}`;
}

interface RefreshCadenceSelectProps {
  locale: MonitorLocale;
  value: RefreshCadence;
  onChange: (next: RefreshCadence) => void;
}

export function RefreshCadenceSelect({ locale, value, onChange }: RefreshCadenceSelectProps) {
  return (
    <label className="range-selector">
      <span>{locale === 'ko' ? '화면 갱신 주기' : 'Display refresh'}</span>
      <select value={value} onChange={(event) => {
        if (isRefreshCadence(event.target.value)) onChange(event.target.value);
      }}>
        {Object.entries(LABELS).map(([key, label]) => <option key={key} value={key}>{label[locale]}</option>)}
      </select>
    </label>
  );
}
