import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  OttoSelfHealsPanel,
  type ReasoningVerbosity,
} from '../../components/agent/OttoSelfHealsPanel';
import {
  OttoTraceInspectorDrawer,
  parseTraceStepEvidence,
} from '../../components/agent/OttoTraceInspectorDrawer';
import type { OttoAutonomousOverviewDto } from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn().mockResolvedValue(null),
}));

function makeRichOverview(): OttoAutonomousOverviewDto {
  return {
    summary: {
      totalAutonomousCount: 2,
      suppressedAlertsCount: 1,
      suppressedAlerts24h: 1,
      suppressedAlerts7d: 1,
      l2SelfHealsCount: 0,
      soaksVerifiedCount: 0,
      collectorRecoveriesCount: 0,
      promotedConfirmedCount: 0,
    },
    byFlowCounts: [
      {
        flowId: 'triage_otto_owned',
        label: 'Otto L2 Ownership Gate',
        totalCount: 1,
        preventedCount: 1,
        escalatedCount: 0,
      },
    ],
    items: [
      {
        id: 'audit-cf-1',
        eventType: 'PRE_ELEVATION_TRIAGE',
        category: 'PRE_ELEVATION_TRIAGE',
        actionId: 'upgrade_cloudflared_tunnel',
        assetSlug: 'update:cloudflared',
        title: 'Otto-Owned Alert Suppressed: Cloudflare Tunnel',
        decision: 'SUPPRESSED_OTTO_OWNED',
        reason: 'Otto owns cloudflared tunnel upgrade (v2026.12.0 -> v2026.12.1) — Pushover alert suppressed.',
        preventedAlert: true,
        traceRunId: null,
        createdAt: '2026-12-16T19:50:29Z',
        evaluationMode: 'DETERMINISTIC_GATE',
        reasoningSteps: [
          {
            stepType: 'SENSE',
            title: 'Observed Alert Candidate (update:cloudflared)',
            detail: 'Detected upstream Cloudflare Tunnel release (v2026.12.0 -> v2026.12.1).',
            status: 'OK',
            durationMs: 0,
            evidence: [
              { label: 'Running Version', value: '2026.12.0', tone: 'muted' },
              { label: 'Latest Version', value: '2026.12.1', tone: 'info' },
            ],
            payloadJson: JSON.stringify({
              runningVersion: '2026.12.0',
              latestVersion: '2026.12.1',
            }),
          },
          {
            stepType: 'POLICY_CHECK',
            title: 'Policy Kernel Ownership Check (upgrade_cloudflared_tunnel)',
            detail: 'Verified L2_AUTO, Kill-Switch off, Circuit Breaker CLOSED.',
            status: 'OK',
            durationMs: 0,
            evidence: [
              { label: 'Policy Mode', value: 'L2_AUTO', tone: 'ok' },
              { label: 'Maintenance Window', value: '02:00–04:00', tone: 'info' },
            ],
            payloadJson: JSON.stringify({
              policyMode: 'L2_AUTO',
              maintenanceWindow: '02:00–04:00',
              killSwitchActive: false,
            }),
          },
        ],
      },
      {
        id: 'audit-def-1',
        eventType: 'MAINTENANCE_DEFERRED',
        category: 'L2_SELF_HEAL',
        actionId: 'upgrade_cloudflared_tunnel',
        assetSlug: 'wsh',
        title: 'Maintenance Window Deferral (wsh)',
        decision: 'DEFERRED',
        reason: 'Steady-state sweep: 1 L2 action(s) deferred until 02:00–04:00 WSH maintenance window',
        preventedAlert: false,
        traceRunId: 'trace-def-1',
        createdAt: '2026-12-16T20:00:00Z',
        evaluationMode: 'POLICY_KERNEL',
      },
    ],
  };
}

describe('Otto reasoning verbosity, step drill-down, and deep-dive inspector', () => {
  it('renders friendly Otto-Owned / Deferred badges and verbosity SegmentedControl', () => {
    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={makeRichOverview()}
        initialExpandedIds={['audit-cf-1']}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
      />
    );

    expect(html).toContain('Otto-Owned (Suppressed)');
    expect(html).toContain('Deferred to Window');
    expect(html).toContain('data-testid="reasoning-verbosity-control"');
    expect(html).toContain('Compact');
    expect(html).toContain('Detailed');
    expect(html).toContain('Verbose');
    expect(html).toContain('data-testid="step-evidence-audit-cf-1-0"');
    expect(html).toContain('2026.12.0');
    expect(html).toContain('2026.12.1');
    expect(html).toContain('L2_AUTO');
    expect(html).toContain('02:00–04:00');
    expect(html).toContain('data-testid="reasoning-step-audit-cf-1-0"');
    expect(html).toContain('data-testid="selfheal-deepdive-audit-cf-1"');
  });

  it('auto-renders M3 adaptive JSON payloads in verbose mode', () => {
    const verbosity: ReasoningVerbosity = 'verbose';
    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={makeRichOverview()}
        initialExpandedIds={['audit-cf-1']}
        initialVerbosity={verbosity}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
      />
    );

    expect(html).toContain('bg-slate-50 dark:bg-[#050b14]');
    expect(html).toContain('text-emerald-900 dark:text-emerald-400');
    expect(html).toContain('&quot;policyMode&quot;: &quot;L2_AUTO&quot;');
  });

  it('renders solid M3 slide-over Forensic Deep-Dive drawer when initialDeepDiveItemId is set', () => {
    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={makeRichOverview()}
        initialDeepDiveItemId="audit-cf-1"
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );

    expect(html).toContain('data-testid="otto-reasoning-deepdive-drawer"');
    expect(html).toContain('role="dialog"');
    expect(html).toContain('bg-white dark:bg-slate-900');
    expect(html).toContain('Evaluated Evidence Matrix');
    expect(html).toContain('Copy Forensic JSON');
    expect(html).toContain('Ask Otto');
  });

  it('parses structured evidence KVs from trace step JSON for OttoTraceInspectorDrawer', () => {
    const kvs = parseTraceStepEvidence(
      JSON.stringify({
        policyMode: 'L2_AUTO',
        killSwitchActive: false,
        circuitBreakerState: 'CLOSED',
        maintenanceWindow: '02:00–04:00',
        runningVersion: '2026.12.0',
        latestVersion: '2026.12.1',
      })
    );
    expect(kvs.find((k) => k.label === 'Policy Mode')?.value).toBe('L2_AUTO');
    expect(kvs.find((k) => k.label === 'Kill-Switch')?.value).toBe('Off');
    expect(kvs.find((k) => k.label === 'Circuit Breaker')?.value).toBe('CLOSED');
    expect(kvs.find((k) => k.label === 'Maintenance Window')?.value).toBe('02:00–04:00');
    expect(typeof OttoTraceInspectorDrawer).toBe('function');
  });
});
