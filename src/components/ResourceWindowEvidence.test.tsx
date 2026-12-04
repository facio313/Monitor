import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { observationBounds, resourceWindow, windowDays } from '../resource-window';
import type { DashboardPayload } from '../types';
import { ResourceWindowEvidence } from './ResourceWindowEvidence';

const start = '2026-11-29T23:58:00.000Z';
const peakAt = '2026-11-29T23:59:00.000Z';
const end = '2026-11-30T00:03:00.000Z';
const sampled = {
  range: '1h',
  // Only three chart points are returned from a larger observation window.
  series: [
    { timestamp: start, cpuPercent: 0, memoryPercent: 71, temperatureC: null, load1: 1.15 },
    { timestamp: peakAt, cpuPercent: 100, memoryPercent: 90, temperatureC: null, load1: 0.42 },
    { timestamp: end, cpuPercent: 0, memoryPercent: null, temperatureC: null, load1: 0 },
  ],
  telemetrySummary: {
    sampleCount: 81, validSamples: { cpuPercent: 81, memoryPercent: 35, temperatureC: 0, load1: 81 },
    cpuAveragePercent: 55.2, cpuPeakPercent: 100, memoryAveragePercent: 70.1, memoryPeakPercent: 90,
    temperatureAverageC: null, temperaturePeakC: null, load1Average: 0.32, load1Peak: 1.15,
  },
} as DashboardPayload;

describe('resource window evidence', () => {
  it('uses all valid observations for the mean and locates the peak without replacing a missing latest value', () => {
    const report = resourceWindow(sampled);
    expect(report.metrics[0]).toMatchObject({ latestValue: 0, averageValue: 55.2, peakAt });
    expect(report.metrics[1]).toMatchObject({ latestValue: null, averageValue: 70.1, validCount: 35 });
    expect(report.metrics[2]).toMatchObject({ averageValue: null, peakAt: null });
    const markup = renderToStaticMarkup(<ResourceWindowEvidence data={sampled} locale="ko" onUnauthorized={() => {}} />);
    expect(markup).toContain('55.2%');
    expect(markup).toContain('35개');
    expect(markup).toContain('aria-label="CPU 사용률 최고 100.0%의 관측값 보기"');
    expect(markup).toContain('aria-expanded="false"');
  });

  it('opens the direct evidence entry, and bounds each day and peak to actual observation times', () => {
    const markup = renderToStaticMarkup(<ResourceWindowEvidence data={sampled} locale="en" initiallyOpen onUnauthorized={() => {}} />);
    expect(markup).toContain('aria-expanded="true"');
    expect(markup).toContain('Observation date (UTC)');
    const localOffset = new Intl.DateTimeFormat('en-US', { timeZoneName: 'shortOffset' })
      .formatToParts(new Date(end)).find(part => part.type === 'timeZoneName')!.value;
    expect(markup).toContain(localOffset + '</time>');
    expect(windowDays(start, end)).toEqual(['2026-11-30', '2026-11-29']);
    expect(observationBounds(start, end, '2026-11-29', null)).toEqual({ from: start, to: '2026-11-29T23:59:59.999Z' });
    expect(observationBounds(start, end, '2026-11-30', null)).toEqual({ from: '2026-11-30T00:00:00.000Z', to: end });
    expect(observationBounds(start, end, '2026-11-29', peakAt)).toEqual({ from: peakAt, to: peakAt });
  });

  it('does not show a fabricated current observation or open an empty history', () => {
    const data = { ...sampled, series: [], telemetrySummary: { ...sampled.telemetrySummary, sampleCount: 0 } };
    const markup = renderToStaticMarkup(<ResourceWindowEvidence data={data} locale="en" initiallyOpen onUnauthorized={() => {}} />);
    expect(markup).toContain('No resource samples were collected');
    expect(markup).not.toContain('Last observed');
    expect(markup).not.toContain('aria-expanded=');
  });
});
