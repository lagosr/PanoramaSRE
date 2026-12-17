import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  OttoUpgradeRadarPanel,
  formatMaintenanceWindow,
  getOttoMaintenanceScheduleInfo,
  isWithinMaintenanceWindow,
} from '../../components/agent/OttoUpgradeRadarPanel';
import { stepBadgeVariant } from '../../components/agent/OttoTraceInspectorDrawer';
import type {
  OttoPolicyRow,
  OttoUpgradeRadarItemRow,
  OttoUpgradeRadarSnapshot,
  OttoWorkstationGuardrails,
} from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn().mockResolvedValue([]),
}));

const BASE_GUARDRAILS: OttoWorkstationGuardrails = {
  pauseOnBattery: true,
  minBatteryPct: 25,
  maxCpuPercent: 80,
  minFreeDiskGb: 15,
  maxConcurrentWorktreeBuilds: 1,
  maxWorktreeDiskGb: 2,
  maxWorktreeAgeDays: 7,
  traceRetentionDays: 30,
  maxTraceRuns: 5000,
  wshMaintenanceWindowEnabled: true,
  wshMaintenanceStartHour: 2,
  wshMaintenanceEndHour: 4,
  wshEscalateHighRiskApt: true,
  autoStageNpmPatches: false,
};

function makePolicy(actionId: string, mode: string): OttoPolicyRow {
  return {
    actionId,
    domain: 'UPGRADE',
    label: actionId,
    description: '',
    assetTier: 'TIER0_CRITICAL',
    mode,
    maxAllowedMode: 'L2_AUTO',
    cooldownSecs: 3600,
    shadowRunsCount: 0,
    shadowAgreedCount: 0,
    promotedAt: null,
    updatedAt: '2026-12-16T00:00:00Z',
  };
}

function makeRadarItem(overrides: Partial<OttoUpgradeRadarItemRow>): OttoUpgradeRadarItemRow {
  return {
    id: 'infra:cloudflared:version',
    assetSlug: 'wsh',
    assetName: 'Cloudflare Tunnel (cloudflared)',
    hostingTarget: 'wsh-docker-service',
    category: 'CLOUDFLARED',
    packageName: 'cloudflared',
    currentVersion: '2026.12.0',
    targetVersion: '2026.12.1',
    semverChange: 'INFRA',
    severity: 'MEDIUM',
    stageable: false,
    advisorySummary: 'New cloudflared release available (2026.12.0 -> 2026.12.1).',
    evidenceJson: '{}',
    status: 'OPEN',
    snoozedUntil: null,
    stagedProposalId: null,
    lastScannedAt: '2026-12-16T19:50:00Z',
    createdAt: '2026-12-16T19:50:00Z',
    ...overrides,
  };
}

function makeSnapshot(items: OttoUpgradeRadarItemRow[]): OttoUpgradeRadarSnapshot {
  return {
    items,
    summary: {
      totalOpen: items.length,
      stageablePatches: 0,
      reportOnlyMinorMajor: 0,
      infraAndSsl: items.length,
      suiteSyncDrift: 0,
      stagedVerifiedPatches: 0,
      snoozedCount: 0,
      actionableHighImpact: items.length,
      prodCves: 0,
      routinePatches: 0,
      addressedCount: 0,
      lastScannedAt: '2026-12-16T19:50:00Z',
    },
    guardrails: BASE_GUARDRAILS,
    resources: {
      onBattery: false,
      batteryPercent: null,
      cpuPercent: 18,
      freeDiskGb: 120,
      worktreesRoot: 'C:\\temp',
      activeWorktreesCount: 0,
      worktreesDiskMb: 0,
      capturedAt: '2026-12-16T19:50:00Z',
    },
    guardrailVerdict: { allowed: true, deferReasons: [] },
    verifiedPatchCounts: {},
    traceRunId: null,
  };
}

describe('Otto maintenance window deferral helpers and UI', () => {
  it('evaluates normal and midnight-crossing maintenance windows accurately', () => {
    expect(formatMaintenanceWindow(BASE_GUARDRAILS)).toBe('02:00–04:00');
    expect(isWithinMaintenanceWindow(BASE_GUARDRAILS, 2)).toBe(true);
    expect(isWithinMaintenanceWindow(BASE_GUARDRAILS, 3)).toBe(true);
    expect(isWithinMaintenanceWindow(BASE_GUARDRAILS, 4)).toBe(false);
    expect(isWithinMaintenanceWindow(BASE_GUARDRAILS, 13)).toBe(false);

    const overnight: OttoWorkstationGuardrails = {
      ...BASE_GUARDRAILS,
      wshMaintenanceStartHour: 23,
      wshMaintenanceEndHour: 2,
    };
    expect(isWithinMaintenanceWindow(overnight, 23)).toBe(true);
    expect(isWithinMaintenanceWindow(overnight, 0)).toBe(true);
    expect(isWithinMaintenanceWindow(overnight, 1)).toBe(true);
    expect(isWithinMaintenanceWindow(overnight, 2)).toBe(false);
    expect(isWithinMaintenanceWindow(overnight, 12)).toBe(false);
  });

  it('computes Otto L2 maintenance schedule info for cloudflared, APT, and reboot items', () => {
    const cfItem = makeRadarItem({});
    const l2Policies = [
      makePolicy('upgrade_cloudflared_tunnel', 'L2_AUTO'),
      makePolicy('wsh_apt_dist_upgrade', 'L2_AUTO'),
      makePolicy('wsh_reboot_host', 'L2_AUTO'),
    ];

    const deferred = getOttoMaintenanceScheduleInfo(
      cfItem,
      l2Policies,
      BASE_GUARDRAILS,
      false,
      false,
      13
    );
    expect(deferred).not.toBeNull();
    expect(deferred?.state).toBe('deferred_window');
    expect(deferred?.windowLabel).toBe('02:00–04:00');
    expect(deferred?.badgeLabel).toBe('Scheduled 02:00–04:00 (Otto L2)');

    const inWindow = getOttoMaintenanceScheduleInfo(
      cfItem,
      l2Policies,
      BASE_GUARDRAILS,
      false,
      false,
      2
    );
    expect(inWindow?.state).toBe('in_window');
    expect(inWindow?.badgeLabel).toBe('Otto L2 · Running Next Sweep');

    // L3_APPROVAL, kill-switch, or tripped breaker returns null
    expect(
      getOttoMaintenanceScheduleInfo(
        cfItem,
        [makePolicy('upgrade_cloudflared_tunnel', 'L3_APPROVAL')],
        BASE_GUARDRAILS,
        false,
        false,
        13
      )
    ).toBeNull();
    expect(
      getOttoMaintenanceScheduleInfo(cfItem, l2Policies, BASE_GUARDRAILS, true, false, 13)
    ).toBeNull();
    expect(
      getOttoMaintenanceScheduleInfo(cfItem, l2Policies, BASE_GUARDRAILS, false, true, 13)
    ).toBeNull();

    // Standard APT (highRisk: false) -> deferred; highRisk: true with wshEscalateHighRiskApt=true -> null
    const lowRiskApt = makeRadarItem({
      id: 'infra:wsh_apt:passwd',
      category: 'WSH_APT_STANDARD',
      packageName: 'passwd',
      evidenceJson: JSON.stringify({ highRisk: false }),
    });
    expect(
      getOttoMaintenanceScheduleInfo(lowRiskApt, l2Policies, BASE_GUARDRAILS, false, false, 13)
        ?.state
    ).toBe('deferred_window');

    const highRiskApt = makeRadarItem({
      id: 'infra:wsh_apt:linux-image-6.18',
      category: 'WSH_APT_SECURITY',
      packageName: 'linux-image-6.18',
      evidenceJson: JSON.stringify({ highRisk: true }),
    });
    expect(
      getOttoMaintenanceScheduleInfo(highRiskApt, l2Policies, BASE_GUARDRAILS, false, false, 13)
    ).toBeNull();

    // WSH reboot item under L2_AUTO -> deferred
    const rebootItem = makeRadarItem({
      id: 'infra:wsh:reboot_required',
      category: 'WSH_REBOOT_REQUIRED',
      packageName: 'wsh-reboot',
    });
    expect(
      getOttoMaintenanceScheduleInfo(rebootItem, l2Policies, BASE_GUARDRAILS, false, false, 13)
        ?.state
    ).toBe('deferred_window');
  });

  it('renders Otto L2 maintenance queue banner and per-item badge in OttoUpgradeRadarPanel', () => {
    const cfItem = makeRadarItem({});
    const snapshot = makeSnapshot([cfItem]);
    const noop = () => {};

    const htmlScheduled = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={snapshot}
        policies={[makePolicy('upgrade_cloudflared_tunnel', 'L2_AUTO')]}
        circuitBreakerTripped={false}
        nowHourOverride={13}
        onRunScan={noop}
        onStageItem={noop}
        onSnoozeItem={noop}
        onPruneWorktrees={noop}
        onOpenApprovalQueue={noop}
        onInspectTrace={noop}
        onAskOtto={noop}
      />
    );
    expect(htmlScheduled).toContain('data-testid="otto-maintenance-deferred-banner"');
    expect(htmlScheduled).toContain('02:00–04:00');
    expect(htmlScheduled).toContain('data-testid="otto-scheduled-badge-infra:cloudflared:version"');
    expect(htmlScheduled).toContain('Scheduled 02:00–04:00 (Otto L2)');

    const htmlL3 = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={snapshot}
        policies={[makePolicy('upgrade_cloudflared_tunnel', 'L3_APPROVAL')]}
        circuitBreakerTripped={false}
        nowHourOverride={13}
        onRunScan={noop}
        onStageItem={noop}
        onSnoozeItem={noop}
        onPruneWorktrees={noop}
        onOpenApprovalQueue={noop}
        onInspectTrace={noop}
        onAskOtto={noop}
      />
    );
    expect(htmlL3).not.toContain('data-testid="otto-maintenance-deferred-banner"');
    expect(htmlL3).not.toContain('data-testid="otto-scheduled-badge-infra:cloudflared:version"');

    const htmlKilled = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={snapshot}
        policies={[makePolicy('upgrade_cloudflared_tunnel', 'L2_AUTO')]}
        killSwitchActive
        nowHourOverride={13}
        onRunScan={noop}
        onStageItem={noop}
        onSnoozeItem={noop}
        onPruneWorktrees={noop}
        onOpenApprovalQueue={noop}
        onInspectTrace={noop}
        onAskOtto={noop}
      />
    );
    expect(htmlKilled).not.toContain('data-testid="otto-maintenance-deferred-banner"');
  });

  it('maps DEFERRED and WARN trace step statuses to warning badge variant', () => {
    expect(stepBadgeVariant('DEFERRED')).toBe('warning');
    expect(stepBadgeVariant('WARN')).toBe('warning');
    expect(stepBadgeVariant('COMPLETED')).toBe('success');
    expect(stepBadgeVariant('FAILED')).toBe('danger');
  });
});
