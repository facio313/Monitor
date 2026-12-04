import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { localized as t, monitorPathForPage } from '../dashboard-model';
import {
  DEFAULT_WATCH_LIMITS, parseWatchLimits, resourceWatchReadings, WATCH_METRICS,
  type WatchLimits, type WatchState,
} from '../resource-watch';
import type { DashboardPayload, MonitorDetailPage, MonitorLocale } from '../types';
import { formatDateTime } from '../utils';
import { Icon } from './Icon';
import './resource-watch.css';

interface ResourceWatchProps {
  data: DashboardPayload | null;
  locale: MonitorLocale;
  subject: string;
  onNavigate: (page: MonitorDetailPage, anchor?: string) => void;
}

const STATE_LABELS: Record<WatchState, readonly [string, string]> = {
  reached: ['기준 도달', 'At or above limit'],
  below: ['기준 미만', 'Below limit'],
  stale: ['지난 관측값', 'Last known'],
  undated: ['시각 미확인', 'Time unknown'],
  unavailable: ['미수집', 'No reading'],
};

// For percentages the full track is 0–100. Extend the temperature scale for
// observed or configured values outside that interval without clipping them.
function WatchMeter({ value, limit, unit }: { value: number | null; limit: number; unit: string }) {
  const low = Math.min(0, value ?? 0, limit);
  const high = Math.max(100, value ?? 0, limit);
  const position = (reading: number) => `${100 * (reading - low) / (high - low)}%`;
  return <span className="watch-meter" aria-hidden="true" title={`${low}${unit} – ${high}${unit}`}>
    {value !== null && <span style={{ width: position(value) }} />}
    <i style={{ left: position(limit) }} />
  </span>;
}

function WatchLimitEditor({ baseline, locale, onSave, onCancel, id }: {
  baseline: WatchLimits; locale: MonitorLocale; id: string;
  onSave: (next: WatchLimits) => void; onCancel: () => void;
}) {
  const [draft, setDraft] = useState<Record<keyof WatchLimits, number | string>>(baseline);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!event.currentTarget.reportValidity()) return;
    const next = { ...baseline };
    for (const { key } of WATCH_METRICS) next[key] = Number(draft[key]);
    onSave(next);
  }
  return (
    <form id={id} className="watch-editor" onSubmit={submit}>
      <p>{t(locale, '최근 측정값이 설정값 이상이면 표시합니다. 이 브라우저의 내 계정에 저장하며, 서버 경보는 수집기 규칙을 따릅니다.', 'Readings at or above a limit are highlighted. Limits are saved for your account in this browser. Server alerts follow collector rules.')}</p>
      <div className="watch-fields">
        {WATCH_METRICS.map((metric) => (
          <label key={metric.key}>
            <span>{metric[locale]}</span>
            <span className="watch-input">
              <input type="number" required step={1} min={metric.min} max={metric.max} value={draft[metric.key]}
                onChange={(event) => setDraft({ ...draft, [metric.key]: event.target.value })} />
              <span>{metric.unit}</span>
            </span>
          </label>
        ))}
      </div>
      <div className="watch-editor-actions">
        <button className="watch-default" type="button" onClick={() => setDraft(DEFAULT_WATCH_LIMITS)}>
          {t(locale, '기본값 불러오기', 'Use defaults')}
        </button>
        <button type="button" onClick={onCancel}>{t(locale, '취소', 'Cancel')}</button>
        <button className="watch-apply" type="submit">{t(locale, '기준 저장', 'Save limits')}</button>
      </div>
    </form>
  );
}

function readSavedLimits(key: string) {
  try {
    return parseWatchLimits(window.localStorage.getItem(key));
  } catch {
    return { ...DEFAULT_WATCH_LIMITS };
  }
}

export function ResourceWatch({ data, locale, subject, onNavigate }: ResourceWatchProps) {
  const storageKey = `monitor.resource-watch.v1.${subject}`;
  const [limits, setLimits] = useState(() => readSavedLimits(storageKey));
  const [editing, setEditing] = useState<WatchLimits | null>(null);
  const [feedback, setFeedback] = useState<'saved' | 'session' | null>(null);
  const editButton = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const formId = useId();
  const readings = resourceWatchReadings(data, limits);

  useEffect(() => {
    function sync(event: StorageEvent) {
      if (event.storageArea === window.localStorage && (event.key === storageKey || event.key === null)) {
        setLimits(readSavedLimits(storageKey));
        setFeedback(null);
      }
    }
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  }, [storageKey]);

  function closeEditor() {
    setEditing(null);
    editButton.current?.focus();
  }

  function saveLimits(draft: WatchLimits) {
    // Preserve edits to other fields from a second tab while this form was open.
    let next = { ...limits };
    try {
      const raw = window.localStorage.getItem(storageKey);
      if (raw !== null) next = parseWatchLimits(raw);
      for (const { key } of WATCH_METRICS) {
        if (draft[key] !== editing?.[key]) next[key] = draft[key];
      }
      window.localStorage.setItem(storageKey, JSON.stringify(next));
      setFeedback('saved');
    } catch {
      next = draft;
      setFeedback('session');
    }
    setLimits(next);
    closeEditor();
  }

  return (
    <section className="resource-watch" aria-labelledby={titleId}>
      <header className="watch-heading">
        <div>
          <h2 id={titleId}>{t(locale, '자원 관찰', 'Resource watch')}</h2>
          {data?.latestObservedAt && <time dateTime={data.latestObservedAt}>
            {t(locale, '최근 측정', 'Last observed')} {formatDateTime(data.latestObservedAt, locale)}
          </time>}
        </div>
        <button ref={editButton} type="button" className="watch-toggle" aria-expanded={editing !== null}
          aria-controls={editing ? formId : undefined}
          onClick={() => { setFeedback(null); setEditing(editing ? null : limits); }}>
          {t(locale, '내 기준 조절', 'Adjust my limits')}
        </button>
      </header>
      {editing && <WatchLimitEditor id={formId} baseline={editing} locale={locale} onSave={saveLimits} onCancel={closeEditor} />}
      <div className="watch-readings">
        {readings.map((reading) => {
          const { key, page, anchor, state, limit, unit, value, mount, missingVolumes } = reading;
          const observed = value === null ? '—'
            : value < limit && Number(value.toFixed(1)) === limit ? `<${limit}`
            : value.toLocaleString(locale, { maximumFractionDigits: 1 });
          return (
            <a key={key} className={`watch-reading watch-${state}`}
              href={`${monitorPathForPage(page)}${data ? `?range=${data.range}` : ''}#${anchor}`}
              onClick={(event) => {
                if (event.button || event.metaKey || event.altKey || event.ctrlKey || event.shiftKey) return;
                event.preventDefault();
                onNavigate(page, anchor);
              }}>
              <span className="watch-metric-name">{reading[locale]}<Icon name="chevron" size={13} /></span>
              <span className="watch-value">{observed}{value !== null && <small>{unit}</small>}</span>
              <WatchMeter value={value} limit={limit} unit={unit} />
              <span className="watch-status"><i aria-hidden="true" />{t(locale, ...STATE_LABELS[state])}</span>
              <span className="watch-limit">{t(locale, '내 기준', 'My limit')} ≥ {limit}{unit}</span>
              {mount && <span className="watch-mount" title={mount}>{t(locale, `볼륨 ${mount}`, `Volume ${mount}`)}</span>}
              {missingVolumes > 0 && <span className="watch-mount">
                {t(locale, `볼륨 ${missingVolumes}개 미수집`, `${missingVolumes} volume(s) unmeasured`)}
              </span>}
            </a>
          );
        })}
      </div>
      <p className="watch-feedback" role="status">{feedback === 'saved'
        ? t(locale, '개인 관찰 기준을 저장했습니다.', 'Your watch limits have been saved.')
        : feedback === 'session'
          ? t(locale, '현재 화면에 적용했습니다. 브라우저 저장소를 사용할 수 없어 새로고침하면 초기화됩니다.', 'Applied to this view. Browser storage is unavailable, so these changes will expire on reload.')
          : ''}</p>
    </section>
  );
}
