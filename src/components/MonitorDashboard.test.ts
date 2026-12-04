import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SessionInfo } from '../api';
import type { DashboardPayload } from '../types';
import { createOverviewDashboardItems, MonitorDashboard } from './MonitorDashboard';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('monitor overview composition', () => {
  it('keeps every established chart widget in the home dashboard', () => {
    const items = createOverviewDashboardItems(
      {} as DashboardPayload,
      'ko',
      '24h',
      () => undefined,
    );

    expect(items.map((item) => item.id)).toEqual([
      'vitals',
      'resources',
      'load',
      'network',
      'storage',
      'containers',
      'power',
      'headroom',
      'reliability',
      'incidents',
      'events',
    ]);
    expect(items.find((item) => item.id === 'reliability')?.layout).toMatchObject({
      h: 5,
      minH: 4,
      maxH: 8,
    });
  });

  it('puts operating status first and names mobile icon controls', () => {
    vi.stubGlobal('window', {
      localStorage: { getItem: () => 'en', setItem: () => undefined },
      location: { search: '' },
    });
    vi.stubGlobal('navigator', { languages: ['en-US'] });
    const viewer: SessionInfo = {
      authenticated: true,
      mode: 'local',
      user: 'operator',
      role: 'admin',
      permissions: [],
    };

    const markup = renderToStaticMarkup(createElement(MonitorDashboard, {
      page: 'overview',
      navigationVersion: 0,
      onNavigate: () => undefined,
      onLogout: async () => undefined,
      onPasswordChanged: () => undefined,
      onUnauthorized: () => undefined,
      viewer,
    }));

    expect(markup).toContain('class="control-skip-link" href="#monitor-main"');
    expect(markup).toContain('<main id="monitor-main" class="control-main" tabindex="-1">');
    expect(markup).toContain('aria-label="Overview"');
    expect(markup).toContain('aria-label="Change password"');
    expect(markup).toContain('aria-label="Sign out"');
    expect(markup).toContain('class="system-strip');
    expect(markup).toContain('Awaiting data');
    expect(markup).toContain('href="/monitor/?range=24h&amp;view=instruments"');
    expect(markup).toContain('href="/monitor/?range=24h&amp;view=samples"');
    expect(markup).toContain('Display refresh');
    expect(markup).not.toContain('data-renderer="monochrome-density-grain-wave"');
    window.location.search = '?range=1h&view=instruments';
    const instruments = renderToStaticMarkup(createElement(MonitorDashboard, {
      page: 'overview', navigationVersion: 0, onNavigate: () => undefined,
      onLogout: async () => undefined, onPasswordChanged: () => undefined,
      onUnauthorized: () => undefined, viewer,
    }));
    expect(instruments).toContain('data-renderer="monochrome-density-grain-wave"');
    expect(instruments).toContain('overview-view-instruments');
  });

  it('moves operational evidence into a sticky alert rail above the primary instruments and restores the mobile traffic table as a scroller', () => {
    const css = readFileSync(new URL('../monitor-dashboard.css', import.meta.url), 'utf8');
    const source = readFileSync(new URL('./MonitorDashboard.tsx', import.meta.url), 'utf8');
    const overviewComposition = source.slice(source.lastIndexOf('return (\n    <div className="control-room"'));

    expect(css).toMatch(/\.current-traffic-table\.table-wrap\s*\{[^}]*display: block;[^}]*overflow-x: auto;/s);
    expect(css).toMatch(/\.health-overview-findings\s*\{[^}]*grid-template-columns: repeat\(3,/s);
    expect(css).toMatch(/\.rule-health-compact \.rule-health-header\s*\{[^}]*min-height: 64px;/s);
    expect(css).toMatch(/\.overview-alert-rail\s*\{[^}]*position: sticky;[^}]*overflow-y: auto;/s);
    expect(overviewComposition).toContain('<aside className="overview-alert-rail"');
    expect(overviewComposition.indexOf('<OperationalHealthOverview')).toBeLessThan(overviewComposition.indexOf('<RuleHealthSummary'));
    expect(overviewComposition.indexOf('<RuleHealthSummary')).toBeLessThan(overviewComposition.indexOf('<SystemEmotionEngine'));
    expect(overviewComposition.indexOf('<SystemEmotionEngine')).toBeLessThan(overviewComposition.indexOf('<AdaptiveGrid'));
    expect(overviewComposition).toContain('<RuleHealthSummary evaluation={data.ruleEvaluation} alerts={data.ruleAlerts} locale={locale} stale={effectiveStale} compactWhenNominal />');
  });

  it('routes the logs page directly to the generic log actions without telemetry-only controls', () => {
    vi.stubGlobal('window', {
      localStorage: { getItem: () => 'en', setItem: () => undefined },
      location: { search: '?range=24h' },
    });
    vi.stubGlobal('navigator', { languages: ['en-US'] });
    const viewer: SessionInfo = {
      authenticated: true,
      mode: 'local',
      user: 'operator',
      role: 'admin',
      permissions: [],
    };

    const markup = renderToStaticMarkup(createElement(MonitorDashboard, {
      page: 'logs',
      navigationVersion: 0,
      onNavigate: () => undefined,
      onLogout: async () => undefined,
      onPasswordChanged: () => undefined,
      onUnauthorized: () => undefined,
      viewer,
    }));

    expect(markup).toContain('Search generic logs');
    expect(markup).toContain('aria-label="Generic log filters"');
    expect(markup).not.toContain('Explore all events');
    expect(markup).not.toContain('class="range-selector"');
    expect(markup).not.toContain('Loading instruments');
  });

  it('connects the infrastructure page to local observability before the long-lived ledger', () => {
    vi.stubGlobal('window', {
      localStorage: { getItem: () => 'en', setItem: () => undefined },
      location: { search: '?range=24h' },
    });
    vi.stubGlobal('navigator', { languages: ['en-US'] });
    const viewer: SessionInfo = {
      authenticated: true,
      mode: 'local',
      user: 'operator',
      role: 'admin',
      permissions: [],
    };

    const markup = renderToStaticMarkup(createElement(MonitorDashboard, {
      page: 'infrastructure',
      navigationVersion: 0,
      onNavigate: () => undefined,
      onLogout: async () => undefined,
      onPasswordChanged: () => undefined,
      onUnauthorized: () => undefined,
      viewer,
    }));

    expect(markup).toContain('Host, agent, and self-health');
    expect(markup).toContain('Loading host state');
    expect(markup).toContain('Remote inventory is not used in local-auth mode');
    expect(markup).toContain('Loading infrastructure ledger');
    expect(markup.indexOf('Host, agent, and self-health')).toBeLessThan(markup.indexOf('Loading infrastructure ledger'));

    const source = readFileSync(new URL('./MonitorDashboard.tsx', import.meta.url), 'utf8');
    const observability = source.slice(
      source.indexOf('<InfrastructureObservability'),
      source.indexOf('<InfrastructureLedger'),
    );
    expect(source).toContain('const data = useSnapshotAge(snapshot, lastUpdated)');
    expect(observability).toContain('data={data}');
    expect(observability).not.toContain('data={snapshot}');
  });
});
