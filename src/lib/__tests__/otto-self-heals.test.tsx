import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  OttoSelfHealsPanel,
  buildAutonomousReasoningModel,
  filterAutonomousActions,
  formatAutonomousReason,
} from '../../components/agent/OttoSelfHealsPanel';
import {
  OttoAgentView,
  resolveOttoNavigationTransition,
} from '../../components/agent/OttoAgentView';
import type { OttoAutonomousOverviewDto } from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn().mockResolvedValue(null),
}));

function makeAutonomousOverview(): OttoAutonomousOverviewDto {
  return {
    summary: {
      totalAutonomousCount: 5,
      suppressedAlertsCount: 3,
      suppressedAlerts24h: 2,
      suppressedAlerts7d: 3,
      l2SelfHealsCount: 1,
      soaksVerifiedCount: 1,
      collectorRecoveriesCount: 1,
      promotedConfirmedCount: 1,
    },
    byFlowCounts: [
      {
        flowId: 'triage_unifi_ghost_mac',
        label: 'UniFi Ghost-MAC Re-Poll',
        totalCount: 2,
        preventedCount: 1,
        escalatedCount: 1,
      },
      {
        flowId: 'triage_appliance_reprobe',
        label: 'Appliance Live Re-Probe',
        totalCount: 1,
        preventedCount: 1,
        escalatedCount: 0,
      },
      {
        flowId: 'triage_app_health_reprobe',
        label: 'App Health Re-Probe',
        totalCount: 0,
        preventedCount: 0,
        escalatedCount: 0,
      },
      {
        flowId: 'triage_backup_grace',
        label: 'GFS Backup Grace',
        totalCount: 0,
        preventedCount: 0,
        escalatedCount: 0,
      },
      {
        flowId: 'triage_collector_retry',
        label: 'Collector Auto-Retry',
        totalCount: 1,
        preventedCount: 1,
        escalatedCount: 0,
      },
      {
        flowId: 'l2_self_heal',
        label: 'Autonomous L2 Self-Heals',
        totalCount: 1,
        preventedCount: 0,
        escalatedCount: 0,
      },
      {
        flowId: 'soak_guard',
        label: 'Soak & WAF Auto-Guards',
        totalCount: 1,
        preventedCount: 0,
        escalatedCount: 0,
      },
    ],
    items: [
      {
        id: 'audit-1',
        eventType: 'PRE_ELEVATION_TRIAGE',
        category: 'PRE_ELEVATION_TRIAGE',
        actionId: 'triage_unifi_ghost_mac',
        assetSlug: '10:63:B9:FE:00:6B',
        title: 'UniFi Ghost-MAC Triage (10:63:B9:FE:00:6B)',
        decision: 'SUPPRESSED_BENIGN',
        reason:
          'Otto First-Pass Triage: ephemeral IP-less MAC 10:63:B9:FE:00:6B vanished on 10s re-poll with 0 CEF/SSH/Auth anomalies — suppressed false HIGH alert.',
        preventedAlert: true,
        traceRunId: null,
        createdAt: '2026-12-12T02:36:41Z',
      },
      {
        id: 'audit-2',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'wsh_apt_dist_upgrade',
        assetSlug: 'wsh',
        title: 'L2 Self-Heal: wsh_apt_dist_upgrade (wsh)',
        decision: 'EXECUTED_L2',
        reason: JSON.stringify({
          exitCode: 0,
          rebootRequired: false,
          verified: true,
          outputTail: ['1 upgraded, 0 newly installed'],
        }),
        preventedAlert: false,
        traceRunId: 'trace-apt-1',
        createdAt: '2026-12-09T09:02:27Z',
      },
      {
        id: 'audit-3',
        eventType: 'SOAK_VERIFIED',
        category: 'SOAK_GUARD',
        actionId: 'rollback_n3_db_safe',
        assetSlug: 'spendy',
        title: 'Post-Deploy Soak Verified (spendy)',
        decision: 'HEALTHY_VERIFIED',
        reason: 'Release beefef9 passed full post-deploy soak window',
        preventedAlert: false,
        traceRunId: 'trace-soak-1',
        createdAt: '2026-12-08T05:19:01Z',
      },
      {
        id: 'audit-4',
        eventType: 'PRE_ELEVATION_TRIAGE',
        category: 'PRE_ELEVATION_TRIAGE',
        actionId: 'triage_unifi_ghost_mac',
        assetSlug: 'DE:AD:BE:EF:00:99',
        title: 'UniFi Ghost-MAC Triage (DE:AD:BE:EF:00:99)',
        decision: 'PROMOTED_CONFIRMED',
        reason: 'MAC obtained privileged IP 172.25.25.99 on re-poll — promoted to Class A HIGH.',
        preventedAlert: false,
        traceRunId: null,
        createdAt: '2026-12-11T10:00:00Z',
      },
    ],
  };
}

describe('Otto Autonomous Self-Heals & Pre-Elevation Triage Dashboard', () => {
  it('supports selfheals sub-tab in resolveOttoNavigationTransition', () => {
    const res = resolveOttoNavigationTransition({
      currentActiveTab: 'hud',
      requestedSubTab: 'selfheals',
      prevNav: { tab: 'ask', nonce: 1 },
      prevInspectTrace: { id: 'trace-old', nonce: 1 },
    });
    expect(res.nextNav).toEqual({ tab: 'selfheals', nonce: 2 });
    expect(res.nextInspectTrace).toEqual({ id: null, nonce: 1 });
  });

  it('formats JSON ACTION_EXECUTION reasons cleanly and filters autonomous action items', () => {
    const overview = makeAutonomousOverview();
    const formatted = formatAutonomousReason(overview.items[1].reason);
    expect(formatted.summary).toContain('Exit 0');
    expect(formatted.summary).toContain('Verified');
    expect(formatted.summary).toContain('No reboot required');
    expect(formatted.rawDetails).toContain('1 upgraded');

    const suppressedOnly = filterAutonomousActions(overview.items, {
      category: 'ALL',
      search: '',
      onlyPrevented: true,
    });
    expect(suppressedOnly.map((i) => i.id)).toEqual(['audit-1']);

    const l2Only = filterAutonomousActions(overview.items, {
      category: 'L2_SELF_HEAL',
      search: 'wsh',
      onlyPrevented: false,
    });
    expect(l2Only.map((i) => i.id)).toEqual(['audit-2']);
  });

  it('renders OttoSelfHealsPanel KPIs, 5-flow coverage strip, rows, and zero native <select> elements', () => {
    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={makeAutonomousOverview()}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );

    expect(html).toContain('Autonomous Self-Heals &amp; Pre-Elevation Triage');
    expect(html).toContain('Alerts Prevented');
    expect(html).toContain('L2 Self-Heals');
    expect(html).toContain('Soaks Verified');
    expect(html).toContain('Confirmed Escalations');
    expect(html).toContain('tabular-nums');
    expect(html).toContain('UniFi Ghost-MAC Re-Poll');
    expect(html).toContain('Appliance Live Re-Probe');
    expect(html).toContain('App Health Re-Probe');
    expect(html).toContain('GFS Backup Grace');
    expect(html).toContain('Collector Auto-Retry');
    expect(html).toContain('10:63:B9:FE:00:6B');
    expect(html).toContain('Prevented Alert');
    expect(html).toContain('Inspect Trace');
    expect(html).toContain('Ask Otto');
    expect(html).not.toContain('<select');
  });

  it('renders empty state cleanly when no autonomous actions exist', () => {
    const emptyOverview: OttoAutonomousOverviewDto = {
      summary: {
        totalAutonomousCount: 0,
        suppressedAlertsCount: 0,
        suppressedAlerts24h: 0,
        suppressedAlerts7d: 0,
        l2SelfHealsCount: 0,
        soaksVerifiedCount: 0,
        collectorRecoveriesCount: 0,
        promotedConfirmedCount: 0,
      },
      byFlowCounts: [],
      items: [],
    };
    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={emptyOverview}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
      />
    );
    expect(html).toContain('No autonomous self-heal or pre-elevation triage events recorded yet');
  });

  it('renders Self-Heals & Triage tab inside OttoAgentView cleanly', () => {
    const html = renderToStaticMarkup(
      <OttoAgentView
        apps={[]}
        status={null}
        policies={[]}
        l4Invariants={[]}
        traces={[]}
        proposals={[]}
        autonomousOverview={makeAutonomousOverview()}
        initialSubView="selfheals"
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(html).toContain('Self-Heals &amp; Triage (5)');
    expect(html).toContain('Autonomous Self-Heals &amp; Pre-Elevation Triage');
  });

  it('builds structured reasoning chains and renders expandable Otto thinking on every entry', () => {
    const overview = makeAutonomousOverview();
    overview.items[0] = {
      ...overview.items[0],
      evaluationMode: 'DETERMINISTIC_GATE',
      reasoningSteps: [
        {
          stepType: 'TRIGGER',
          title: 'Ephemeral Client Sighting Detected',
          detail: 'UniFi controller reported client 10:63:B9:FE:00:6B without steady IP.',
          status: 'OK',
        },
        {
          stepType: 'CHECK',
          title: '10s Re-Poll & Privilege Signal Check',
          detail: 'Re-polled UniFi stations; client vanished with 0 CEF/SSH/Auth anomalies.',
          status: 'OK',
        },
        {
          stepType: 'VERDICT',
          title: 'Decision: SUPPRESSED_BENIGN',
          detail: overview.items[0].reason,
          status: 'OK',
        },
      ],
    };
    overview.items[1] = {
      ...overview.items[1],
      evaluationMode: 'LLM_AND_POLICY',
      thinkingSummaryMd: 'Verified 0 high-risk APT blockers and host health nominal before L2 upgrade.',
      reasoningSteps: [
        {
          stepType: 'POLICY_KERNEL',
          title: 'Policy Kernel re-check -> AllowL2Auto',
          detail: 'No Kill-Switch, no Circuit Breaker, maintenance window satisfied.',
          status: 'OK',
        },
      ],
    };

    const triageModel = buildAutonomousReasoningModel(overview.items[0]);
    expect(triageModel.modeLabel).toContain('Deterministic Gate');
    expect(triageModel.steps).toHaveLength(3);

    const llmModel = buildAutonomousReasoningModel(overview.items[1]);
    expect(llmModel.modeLabel).toContain('Deep-Thinking');
    expect(llmModel.thinkingSummaryMd).toContain('0 high-risk APT blockers');
    expect(llmModel.rawDetails).toContain('1 upgraded');

    // Item without backend-hydrated steps still gets deterministic fallback steps
    const fallbackModel = buildAutonomousReasoningModel(overview.items[3]);
    expect(fallbackModel.steps.length).toBeGreaterThanOrEqual(3);

    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={overview}
        initialExpandedIds={['audit-1', 'audit-2']}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );

    // Every entry (including audit-1..audit-4) exposes an expand toggle
    for (const item of overview.items) {
      expect(html).toContain(`data-testid="selfheal-expand-${item.id}"`);
    }
    expect(html).toContain('data-testid="selfheal-reasoning-audit-1"');
    expect(html).toContain('data-testid="selfheal-reasoning-audit-2"');
    expect(html).toContain('Otto&#x27;s Reasoning Chain');
    expect(html).toContain('Ephemeral Client Sighting Detected');
    expect(html).toContain('0 high-risk APT blockers');
    expect(html).toContain('bg-slate-50 dark:bg-[#050b14]');
    expect(html).not.toContain('<select');
  });

  it('includes triage_smoke_recheck in Pre-Elevation gates and renders smoke recheck entries', () => {
    const overview = makeAutonomousOverview();
    overview.byFlowCounts.push({
      flowId: 'triage_smoke_recheck',
      label: 'Smoke Failure Re-Check',
      totalCount: 1,
      preventedCount: 0,
      escalatedCount: 1,
    });
    overview.items.push({
      id: 'audit-smoke-1',
      eventType: 'PRE_ELEVATION_TRIAGE',
      category: 'PRE_ELEVATION_TRIAGE',
      actionId: 'triage_smoke_recheck',
      assetSlug: 'smoke:latest',
      title: 'Smoke Failure Re-Check & RCA',
      decision: 'PROMOTED_CONFIRMED',
      reason: 'Otto First-Pass Triage: Smoke Suite re-run confirmed persistent failure (1/41 failed). SendGrid http_401.',
      preventedAlert: false,
      traceRunId: null,
      createdAt: '2026-12-15T00:01:00Z',
    });

    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={overview}
        initialExpandedIds={['audit-smoke-1']}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
      />
    );
    expect(html).toContain('data-testid="triage-flow-triage_smoke_recheck"');
    expect(html).toContain('data-testid="selfheal-reasoning-audit-smoke-1"');
  });
});
