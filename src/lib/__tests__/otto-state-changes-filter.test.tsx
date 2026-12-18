import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  OttoSelfHealsPanel,
  classifyAutonomousImpact,
  filterAutonomousActions,
  isStateChangingAction,
} from '../../components/agent/OttoSelfHealsPanel';
import { normalizeTraceStepPresentation } from '../../components/agent/OttoTraceInspectorDrawer';
import type { OttoAutonomousActionItem, OttoAutonomousOverviewDto } from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn().mockResolvedValue(null),
}));

function makeStateChangeOverview(): OttoAutonomousOverviewDto {
  return {
    summary: {
      totalAutonomousCount: 7,
      suppressedAlertsCount: 1,
      suppressedAlerts24h: 1,
      suppressedAlerts7d: 1,
      l2SelfHealsCount: 2,
      soaksVerifiedCount: 1,
      collectorRecoveriesCount: 0,
      promotedConfirmedCount: 0,
      stateChangesCount: 4,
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
        id: 'audit-cf-l2',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'upgrade_cloudflared_tunnel',
        assetSlug: 'wsh',
        title: 'L2 Self-Heal: upgrade_cloudflared_tunnel (wsh)',
        decision: 'EXECUTED_L2',
        reason: JSON.stringify({
          exitCode: 0,
          runningVersion: '2026.12.2',
          latestVersion: '2026.12.2',
          verified: true,
        }),
        preventedAlert: false,
        traceRunId: 'trace-cf-2',
        createdAt: '2026-12-18T09:05:15Z',
        evaluationMode: 'POLICY_KERNEL',
        mutatedState: true,
        impactDomain: 'SITE',
        executionDurationMs: 15562,
        reasoningSteps: [
          {
            stepType: 'POLICY_KERNEL',
            title: "Execution-time Policy Kernel re-check for 'upgrade_cloudflared_tunnel' (L2_AUTO) -> AllowL2Auto",
            detail: 'Checks passed · AllowL2Auto',
            status: 'OK',
            durationMs: 1,
          },
          {
            stepType: 'EXECUTE',
            title: 'Cloudflare Tunnel upgraded & verified cleanly (cloudflared running 2026.12.2, latest 2026.12.2).',
            detail: 'Job otto-upgrade_cloudflared_tunnel-wsh completed',
            status: 'OK',
            durationMs: 15562,
          },
          {
            stepType: 'OUTCOME_VERIFY',
            title: JSON.stringify({
              exitCode: 0,
              latestVersion: '2026.12.2',
              runningVersion: '2026.12.2',
              verified: true,
              outputTail: ['Active Version  : 2026.12.2', 'Container Status: cloudflared: Up 3 seconds'],
            }),
            detail: 'Exit code 0 · Verified PASS',
            status: 'OK',
            durationMs: 0,
            payloadJson: JSON.stringify({
              completedAt: '2026-12-18T09:05:15Z',
              durationMs: 15562,
              execDetail: 'Cloudflare Tunnel upgraded & verified cleanly.',
            }),
          },
        ],
      },
      {
        id: 'audit-apt-l3',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'wsh_apt_dist_upgrade',
        assetSlug: 'wsh',
        title: 'L3 Approved Execution: wsh_apt_dist_upgrade (wsh)',
        decision: 'EXECUTED_L3',
        reason: JSON.stringify({
          exitCode: 0,
          rebootRequired: false,
          outputTail: ['Setting up docker-ce (5:29.10.2)'],
        }),
        preventedAlert: false,
        traceRunId: 'trace-apt-l3',
        createdAt: '2026-12-11T17:08:44Z',
        evaluationMode: 'POLICY_KERNEL',
        mutatedState: true,
        impactDomain: 'SYSTEM',
        executionDurationMs: 14200,
      },
      {
        id: 'audit-gfs-l2',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'run_gfs_backup',
        assetSlug: 'backup:gfs',
        title: 'L2 Self-Heal: Automated GFS Database Backup',
        decision: 'EXECUTED_L2',
        reason: '[INFO] Backup Run Completed with status: Success',
        preventedAlert: false,
        traceRunId: 'trace-gfs-2',
        createdAt: '2026-12-18T07:16:21Z',
        evaluationMode: 'POLICY_KERNEL',
        mutatedState: true,
        impactDomain: 'DATA',
        executionDurationMs: 86933,
      },
      {
        id: 'audit-waf-revert',
        eventType: 'WAF_TTL_RECONCILE',
        category: 'WAF_AUTO_DEFENSE',
        actionId: 'apply_cf_temp_challenge',
        assetSlug: 'panoramadr.com',
        title: 'WAF TTL Lease Auto-Reconciled (panoramadr.com)',
        decision: 'EXPIRED_REVERTED',
        reason: 'Expired 30m challenge rule automatically removed from zone ruleset.',
        preventedAlert: false,
        traceRunId: null,
        createdAt: '2026-12-15T04:00:00Z',
        evaluationMode: 'POLICY_KERNEL',
        mutatedState: true,
        impactDomain: 'SITE',
      },
      {
        id: 'audit-deferred',
        eventType: 'MAINTENANCE_DEFERRED',
        category: 'L2_SELF_HEAL',
        actionId: 'upgrade_cloudflared_tunnel',
        assetSlug: 'wsh',
        title: 'Maintenance Window Deferral (wsh)',
        decision: 'DEFERRED',
        reason: 'Steady-state sweep deferred until 02:00-04:00 WSH maintenance window',
        preventedAlert: false,
        traceRunId: 'trace-def-1',
        createdAt: '2026-12-18T07:19:49Z',
      },
      {
        id: 'audit-suppressed',
        eventType: 'PRE_ELEVATION_TRIAGE',
        category: 'PRE_ELEVATION_TRIAGE',
        actionId: 'upgrade_cloudflared_tunnel',
        assetSlug: 'update:cloudflared',
        title: 'Otto-Owned Alert Suppressed: Cloudflare Tunnel',
        decision: 'SUPPRESSED_OTTO_OWNED',
        reason: 'Otto owns cloudflared upgrade — Pushover alert suppressed.',
        preventedAlert: true,
        traceRunId: 'trace-triage-1',
        createdAt: '2026-12-17T17:39:09Z',
      },
      {
        id: 'audit-soak-ok',
        eventType: 'SOAK_VERIFIED',
        category: 'SOAK_GUARD',
        actionId: 'rollback_n3_db_safe',
        assetSlug: 'spendy',
        title: 'Post-Deploy Soak Verified (spendy)',
        decision: 'HEALTHY_VERIFIED',
        reason: 'Release passed 15m post-deploy soak window',
        preventedAlert: false,
        traceRunId: 'trace-soak-1',
        createdAt: '2026-12-17T06:00:00Z',
      },
    ],
  };
}

describe('Otto Self-Heals state-change filtering, impact classification, and trace output polish', () => {
  it('classifies DATA / SYSTEM / SITE state changes vs non-mutating actions with fallback parity', () => {
    const base: Omit<OttoAutonomousActionItem, 'id' | 'eventType' | 'category' | 'actionId' | 'decision'> = {
      assetSlug: 'wsh',
      title: 'Test',
      reason: 'Test',
      preventedAlert: false,
      traceRunId: null,
      createdAt: '2026-12-18T09:00:00Z',
    };

    expect(
      classifyAutonomousImpact({
        ...base,
        id: '1',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'upgrade_cloudflared_tunnel',
        decision: 'EXECUTED_L2',
      })
    ).toEqual({ mutatedState: true, impactDomain: 'SITE' });

    expect(
      classifyAutonomousImpact({
        ...base,
        id: '2',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'wsh_apt_dist_upgrade',
        decision: 'EXECUTED_L3',
      })
    ).toEqual({ mutatedState: true, impactDomain: 'SYSTEM' });

    expect(
      classifyAutonomousImpact({
        ...base,
        id: '3',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'run_gfs_backup',
        decision: 'EXECUTED_L2',
      })
    ).toEqual({ mutatedState: true, impactDomain: 'DATA' });

    expect(
      classifyAutonomousImpact({
        ...base,
        id: '4',
        eventType: 'SOAK_ROLLBACK',
        category: 'SOAK_GUARD',
        actionId: 'rollback_n3_db_safe',
        decision: 'ROLLED_BACK',
      })
    ).toEqual({ mutatedState: true, impactDomain: 'SITE' });

    expect(
      classifyAutonomousImpact({
        ...base,
        id: '5',
        eventType: 'WAF_TTL_RECONCILE',
        category: 'WAF_AUTO_DEFENSE',
        actionId: 'apply_cf_temp_challenge',
        decision: 'EXPIRED_REVERTED',
      })
    ).toEqual({ mutatedState: true, impactDomain: 'SITE' });

    expect(
      isStateChangingAction({
        ...base,
        id: '6',
        eventType: 'MAINTENANCE_DEFERRED',
        category: 'L2_SELF_HEAL',
        actionId: 'upgrade_cloudflared_tunnel',
        decision: 'DEFERRED',
      })
    ).toBe(false);

    expect(
      isStateChangingAction({
        ...base,
        id: '7',
        eventType: 'SOAK_VERIFIED',
        category: 'SOAK_GUARD',
        actionId: 'rollback_n3_db_safe',
        decision: 'HEALTHY_VERIFIED',
      })
    ).toBe(false);

    expect(
      isStateChangingAction({
        ...base,
        id: '8',
        eventType: 'ACTION_EXECUTION',
        category: 'L2_SELF_HEAL',
        actionId: 'wsh_apt_dist_upgrade',
        decision: 'FAILED',
      })
    ).toBe(false);
  });

  it('filters by scope (changes/prevented/issues), impactDomain, search across versions/steps, and backward-compatible onlyPrevented', () => {
    const items = makeStateChangeOverview().items;

    const changes = filterAutonomousActions(items, {
      category: 'ALL',
      search: '',
      onlyPrevented: false,
      scope: 'changes',
    });
    expect(changes.map((i) => i.id)).toEqual([
      'audit-cf-l2',
      'audit-apt-l3',
      'audit-gfs-l2',
      'audit-waf-revert',
    ]);

    const siteChanges = filterAutonomousActions(items, {
      category: 'ALL',
      search: '',
      onlyPrevented: false,
      scope: 'changes',
      impactDomain: 'SITE',
    });
    expect(siteChanges.map((i) => i.id)).toEqual(['audit-cf-l2', 'audit-waf-revert']);

    const systemChanges = filterAutonomousActions(items, {
      category: 'ALL',
      search: '',
      onlyPrevented: false,
      scope: 'changes',
      impactDomain: 'SYSTEM',
    });
    expect(systemChanges.map((i) => i.id)).toEqual(['audit-apt-l3']);

    const dataChanges = filterAutonomousActions(items, {
      category: 'ALL',
      search: '',
      onlyPrevented: false,
      scope: 'changes',
      impactDomain: 'DATA',
    });
    expect(dataChanges.map((i) => i.id)).toEqual(['audit-gfs-l2']);

    const prevented = filterAutonomousActions(items, {
      category: 'ALL',
      search: '',
      onlyPrevented: false,
      scope: 'prevented',
    });
    expect(prevented.map((i) => i.id)).toEqual(['audit-suppressed']);

    const versionSearch = filterAutonomousActions(items, {
      category: 'ALL',
      search: '2026.12.2',
      onlyPrevented: false,
      scope: 'changes',
    });
    expect(versionSearch.map((i) => i.id)).toEqual(['audit-cf-l2']);

    const legacyPrevented = filterAutonomousActions(items, {
      category: 'ALL',
      search: '',
      onlyPrevented: true,
    });
    expect(legacyPrevented.map((i) => i.id)).toEqual(['audit-suppressed']);
  });

  it('normalizes raw-JSON OUTCOME_VERIFY step titles, merges evidence, and extracts command output', () => {
    const presented = normalizeTraceStepPresentation({
      stepType: 'OUTCOME_VERIFY',
      title: JSON.stringify({
        exitCode: 0,
        latestVersion: '2026.12.2',
        runningVersion: '2026.12.2',
        verified: true,
        outputTail: ['Active Version  : 2026.12.2', 'Container Status: cloudflared: Up 3 seconds'],
      }),
      detail: 'Exit code 0',
      payloadJson: JSON.stringify({
        completedAt: '2026-12-18T09:05:15Z',
        durationMs: 15562,
        execDetail: 'Cloudflare Tunnel upgraded & verified cleanly.',
      }),
    });

    expect(presented.headline.startsWith('Outcome Verification')).toBe(true);
    expect(presented.headline.trim().startsWith('{')).toBe(false);
    expect(presented.commandOutput).toContain('Active Version  : 2026.12.2');
    expect(presented.evidence.some((kv) => kv.label === 'Exit Code' && kv.value === '0')).toBe(true);
    expect(presented.evidence.some((kv) => kv.label === 'Running Version' && kv.value === '2026.12.2')).toBe(true);
  });

  it('renders quick-filter controls, impact badges, execution flow strip, L3 badge, and sanitized output blocks in Changes Made view', () => {
    const html = renderToStaticMarkup(
      <OttoSelfHealsPanel
        overview={makeStateChangeOverview()}
        initialScope="changes"
        initialExpandedIds={['audit-cf-l2']}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );

    expect(html).toContain('data-testid="autonomous-scope-filter"');
    expect(html).toContain('All Activity');
    expect(html).toContain('Changes Made');
    expect(html).toContain('Prevented Alerts');
    expect(html).toContain('Issues &amp; Rollbacks');
    expect(html).toContain('data-testid="impact-domain-filter"');
    expect(html).toContain('Site &amp; Ingress');
    expect(html).toContain('System &amp; Host');
    expect(html).toContain('Data &amp; Backups');
    expect(html).toContain('Changes Applied');
    expect(html).toContain('Changed Site');
    expect(html).toContain('Changed System');
    expect(html).toContain('Changed Data');
    expect(html).toContain('L3 Approved Execution');
    expect(html).toContain('data-testid="execution-flow-strip-audit-cf-l2"');
    expect(html).toContain('15.6s');
    expect(html).toContain('Outcome Verification');
    expect(html).toContain('Command / Verification Output');
    expect(html).toContain('Active Version  : 2026.12.2');
    expect(html).toContain('bg-slate-50 dark:bg-[#050b14]');
    // Deferred / Suppressed / Soak Verified items must be filtered out under initialScope="changes"
    expect(html).not.toContain('Maintenance Window Deferral');
    expect(html).not.toContain('Otto-Owned Alert Suppressed');
    expect(html).not.toContain('Post-Deploy Soak Verified');
    expect(html).not.toContain('<select');
  });
});
