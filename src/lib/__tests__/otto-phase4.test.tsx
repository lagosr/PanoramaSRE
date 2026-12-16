import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  OttoUpgradeRadarPanel,
  getOttoRadarCueAction,
} from '../../components/agent/OttoUpgradeRadarPanel';
import { OttoAgentView } from '../../components/agent/OttoAgentView';
import { SettingsView } from '../../components/settings/SettingsView';
import { ThemeProvider } from '../../context/ThemeContext';
import { OttoDefensePanel } from '../../components/agent/OttoDefensePanel';
import { AskOttoPanel } from '../../components/agent/AskOttoPanel';
import { PriorityAttentionQueue } from '../../components/hud/PriorityAttentionQueue';
import { AlertsInboxDrawer } from '../../components/layout/AlertsInboxDrawer';
import { DietPiHostView } from '../../components/dietpi/DietPiHostView';
import { McpBridgeBanner } from '../../components/local-dev/McpBridgeBanner';
import { FleetAppCard } from '../../components/hud/FleetAppCard';
import { ReleaseFleetRail } from '../../components/releases/ReleaseFleetRail';
import type {
  DiscoveredApp,
  McpBridgeStatus,
  OttoPolicyRow,
  OttoProposalRow,
  OttoUpgradeRadarItemRow,
  OttoUpgradeRadarSnapshot,
  WshSnapshot,
} from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn().mockResolvedValue([]),
}));

vi.mock('@tauri-apps/plugin-opener', () => ({
  openUrl: vi.fn().mockResolvedValue(undefined),
}));

function makeDiscoveredApp(slug: string, displayName: string): DiscoveredApp {
  return {
    workspacePath: `C:\\Users\\rodrigo\\Documents\\AG Projects\\${displayName}`,
    manifest: {
      schemaVersion: 1,
      appId: slug,
      slug,
      hostingTarget: 'wsh-docker',
      displayName,
      portalTitle: displayName,
      description: `${displayName} app`,
      basePath: `/${slug}`,
      port: 3002,
      containerName: slug,
      composeProject: slug,
      remoteAppRoot: `/opt/${slug}`,
      dataVolume: `/var/data/${slug}/data`,
      localSqlitePath: `data/${slug}.sqlite`,
      themeColor: 'indigo',
      icon: 'Activity',
      portalOrder: 1,
      roles: ['admin'],
      sre: {
        deployScript: 'deploy-docker.ps1',
        dbScript: 'db-manager.ps1',
        devCommand: 'npm run dev',
        healthEndpoint: `/${slug}/api/health`,
        manifestEndpoint: `/${slug}/api/auth/manifest`,
        testCommand: 'npm test',
        typecheckCommand: 'npx tsc --noEmit',
        requiresAuthInDev: true,
        automatedBackupDefault: true,
        exposeInRemotePortal: true,
        cronJobs: [],
        cronLegacyFiles: [],
      },
    },
    provenanceState: 'IN_SYNC',
    health: {
      status: 'healthy',
      version: '1.3.4',
      database: 'connected',
      release: {
        release_id: '1.3.4+abc1234',
        semver: '1.3.4',
        image_tag: '1.3.4-abc1234',
        commit_sha: 'abc1234',
        commit_short: 'abc1234',
        commit_subject: 'feat: baseline',
        branch: 'main',
        dirty: false,
        deployed_at: '2026-11-28T19:00:00Z',
      },
    },
  };
}

function makeRadarSnapshot(overrides?: Partial<OttoUpgradeRadarSnapshot>): OttoUpgradeRadarSnapshot {
  return {
    items: [
      {
        id: 'app:biomed:npm:zod',
        assetSlug: 'biomed',
        assetName: 'BiomedMaven',
        hostingTarget: 'wsh-docker',
        category: 'NPM_PATCH',
        packageName: 'zod',
        currentVersion: '3.23.1',
        targetVersion: '3.23.8',
        semverChange: 'PATCH',
        severity: 'LOW',
        stageable: true,
        advisorySummary: 'Safe patch release available for zod (3.23.1 -> 3.23.8).',
        evidenceJson: '{}',
        status: 'OPEN',
        snoozedUntil: null,
        stagedProposalId: null,
        lastScannedAt: '2026-11-28T20:00:00Z',
        createdAt: '2026-11-28T20:00:00Z',
      },
      {
        id: 'app:biomed:npm:next',
        assetSlug: 'biomed',
        assetName: 'BiomedMaven',
        hostingTarget: 'wsh-docker',
        category: 'NPM_MINOR_MAJOR',
        packageName: 'next',
        currentVersion: '16.1.0',
        targetVersion: '17.0.0',
        semverChange: 'MAJOR',
        severity: 'INFO',
        stageable: false,
        advisorySummary: 'MAJOR update available for next (16.1.0 -> 17.0.0). Report-Only under SemVer Major/Minor Lock.',
        evidenceJson: '{}',
        status: 'OPEN',
        snoozedUntil: null,
        stagedProposalId: null,
        lastScannedAt: '2026-11-28T20:00:00Z',
        createdAt: '2026-11-28T20:00:00Z',
      },
    ],
    summary: {
      totalOpen: 2,
      stageablePatches: 1,
      reportOnlyMinorMajor: 1,
      infraAndSsl: 0,
      suiteSyncDrift: 0,
      stagedVerifiedPatches: 1,
      snoozedCount: 0,
      lastScannedAt: '2026-11-28T20:00:00Z',
    },
    guardrails: {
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
      wshEscalateHighRiskApt: false,
    },
    resources: {
      onBattery: false,
      batteryPercent: 100,
      cpuPercent: 24.5,
      freeDiskGb: 112.4,
      worktreesRoot: 'C:\\Users\\rodrigo\\AppData\\Local\\com.panoramadr.sre\\agent-worktrees',
      activeWorktreesCount: 0,
      worktreesDiskMb: 0,
      capturedAt: '2026-11-28T20:00:00Z',
    },
    guardrailVerdict: {
      allowed: true,
      deferReasons: [],
    },
    verifiedPatchCounts: { biomed: 1 },
    traceRunId: 'trace-radar-1',
    ...overrides,
  };
}

describe('Otto AI SRE Phase 4 — Upgrade Radar, Verified Patch Badges & Read-Only MCP Handoff UI', () => {
  it('defaults Upgrade Radar to High-Impact Actionable items and isolates patches/Major into opt-in tabs', () => {
    const defaultHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={makeRadarSnapshot()}
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );

    expect(defaultHtml).toContain('Full-Stack Upgrade Radar');
    expect(defaultHtml).toContain('High-Impact Actionable (0)');
    expect(defaultHtml).toContain('Optional Direct Patches (1)');
    expect(defaultHtml).toContain('Optional Minor / Major (1)');
    expect(defaultHtml).toContain('All High-Impact Security &amp; Infrastructure Clean');

    const patchesHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={makeRadarSnapshot()}
        initialViewTab="patches"
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(patchesHtml).toContain('Stage in Worktree Now');
    expect(patchesHtml).toContain('stage-worktree-btn-app:biomed:npm:zod');

    const optionalHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={makeRadarSnapshot()}
        initialViewTab="optional"
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    // Major update MUST be Report-Only with zero auto-stage button
    expect(optionalHtml).toContain('Report-Only (MAJOR)');
    expect(optionalHtml).not.toContain('stage-worktree-btn-app:biomed:npm:next');
  });

  it('surfaces Workstation Resource Guardrails deferral warning when battery/CPU/disk gate triggers', () => {
    const html = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={makeRadarSnapshot({
          guardrailVerdict: {
            allowed: false,
            deferReasons: ['Workstation is on battery power (42%) and Pause on Battery is enabled.'],
          },
        })}
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );

    expect(html).toContain('Worktree Deferred (Guardrail)');
    expect(html).toContain('Workstation is on battery power (42%)');
  });

  it('renders 1 Verified Patch badges on FleetAppCard and ReleaseFleetRail', () => {
    const biomed = makeDiscoveredApp('biomed', 'BiomedMaven');

    const cardHtml = renderToStaticMarkup(
      <FleetAppCard
        app={biomed}
        agentBadge={{ kind: 'patch', label: '1 Verified Patch' }}
        onClickAgentBadge={vi.fn()}
        onOpenApp={vi.fn()}
        onInspectComposition={vi.fn()}
      />
    );
    expect(cardHtml).toContain('1 Verified Patch');
    expect(cardHtml).toContain('fleet-agent-badge-biomed');

    const railHtml = renderToStaticMarkup(
      <ReleaseFleetRail
        apps={[biomed]}
        selectedSlug="biomed"
        onSelectApp={vi.fn()}
        batchSelectedOrder={[]}
        onToggleBatchSlug={vi.fn()}
        onSelectAllBehindBatch={vi.fn()}
        onClearBatchSelection={vi.fn()}
        onOpenBatchDeploy={vi.fn()}
        onInspectApp={vi.fn()}
        getAppDeployJob={() => undefined}
        isInitialSyncComplete={true}
        networkPosture="LAN_DIRECT"
        verifiedPatchCountsBySlug={{ biomed: 1 }}
      />
    );
    expect(railHtml).toContain('1 PATCH');
    expect(railHtml).toContain('rail-patch-badge-biomed');
  });

  it('renders live Antigravity MCP handoff counts and read-only Otto MCP tools in McpBridgeBanner', () => {
    const status: McpBridgeStatus = {
      isOnline: true,
      instanceId: 'sre-installed-1234',
      pid: 1234,
      channel: 'installed',
      pipeName: '\\\\.\\pipe\\panoramasre-ctl-1234-abcd',
      totalRequests: 18,
      activeConnections: 1,
      securityAlerts: 0,
      siblingInstances: 1,
      isPrimaryElected: true,
      pendingHandoffsCount: 2,
      recentHandoffs: [
        {
          id: 'handoff-upg-1',
          proposalId: null,
          traceRunId: 'trace-upg-1',
          appSlug: 'biomed',
          category: 'FAILED_UPGRADE',
          summary: 'Worktree vitest failure on zod patch',
          logsScrubbed: '1 test failed',
          diffPatch: '+ "zod": "3.23.8"',
          status: 'OPEN',
          createdAt: '2026-11-28T20:00:00Z',
        },
      ],
    };

    const html = renderToStaticMarkup(<McpBridgeBanner status={status} />);
    expect(html).toContain('10 MCP Tools');
    expect(html).toContain('2 open');
    expect(html).toContain('sre_agent_status');
    expect(html).toContain('sre_agent_handoffs');
    expect(html).toContain('sre_agent_traces');
  });

  it('renders Upgrade Radar 6th tab and Send to Antigravity MCP button in OttoAgentView Approval Queue', () => {
    const patchProposal: OttoProposalRow = {
      id: 'prop-patch-1',
      traceRunId: 'trace-patch-1',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'biomed',
      assetTier: 'TIER1_CHILD_APP',
      actionId: 'deploy_verified_patch',
      paramsJson: '{"packageName":"zod","targetVersion":"3.23.8"}',
      title: 'Verified Patch Ready: BiomedMaven (zod -> 3.23.8)',
      severity: 'LOW',
      confidence: 0.96,
      rcaSummary: 'Staged in isolated worktree and passed tsc, vitest, and -VerifyLocal.',
      evidenceJson: '{}',
      diffPreview: '- "zod": "3.23.1"\n+ "zod": "3.23.8"',
      rollbackPlanJson: '{"strategy":"N-3"}',
      blastRadiusFlagsJson: '["ISOLATED_WORKTREE_VERIFIED"]',
      status: 'PENDING_APPROVAL',
      createdAt: '2026-11-28T20:00:00Z',
    };

    const html = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('biomed', 'BiomedMaven')]}
        status={null}
        policies={[]}
        l4Invariants={[]}
        traces={[]}
        proposals={[patchProposal]}
        initialSubView="approvals"
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(html).toContain('Upgrade Radar (0)');
    expect(html).toContain('Verified Patch Ready: BiomedMaven');
    expect(html).toContain('Send to Antigravity MCP');
  });

  it('surfaces Shadow Burn-In posture, 1-click presets, and unified L3 + Shadow proposals in OttoAgentView', () => {
    const shadowPolicies: OttoPolicyRow[] = [
      {
        actionId: 'wsh_apt_dist_upgrade',
        label: 'DietPi WSH APT dist-upgrade',
        domain: 'UPGRADE',
        assetTier: 'TIER0_CRITICAL',
        mode: 'SHADOW',
        maxAllowedMode: 'L3_APPROVAL',
        cooldownSecs: 3600,
        description: 'Upgrade Debian packages on WSH.',
        shadowRunsCount: 8,
        shadowAgreedCount: 7,
        updatedAt: '2026-11-29T08:00:00Z',
      },
      {
        actionId: 'prune_buildkit_cache',
        label: 'Prune BuildKit Cache',
        domain: 'HEAL',
        assetTier: 'TIER2_LOCAL_WORKSTATION',
        mode: 'SHADOW',
        maxAllowedMode: 'L2_AUTO',
        cooldownSecs: 3600,
        description: 'Prune stale BuildKit cache.',
        shadowRunsCount: 2,
        shadowAgreedCount: 2,
        updatedAt: '2026-11-29T08:00:00Z',
      },
    ];

    const wshL3Proposal: OttoProposalRow = {
      id: 'prop-wsh-l3',
      traceRunId: 'trace-wsh-1',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'wsh',
      assetTier: 'TIER0_CRITICAL',
      actionId: 'wsh_apt_dist_upgrade',
      paramsJson: '{"aptCount":3}',
      title: 'WSH DietPi Updates Ready: 3 APT packages (1 security) + DietPi OS 9.10.0 -> 9.11.2',
      severity: 'HIGH',
      confidence: 0.96,
      rcaSummary: 'Pending security updates detected on wsh.panoramadr.com.',
      evidenceJson: '{}',
      diffPreview: '+ [SECURITY] openssl (3.0.14 -> 3.0.15)',
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '["TIER0_CRITICAL","SECURITY_PATCHES"]',
      status: 'PENDING_APPROVAL',
      createdAt: '2026-11-29T08:55:00Z',
    };

    const shadowDryRunProposal: OttoProposalRow = {
      id: 'prop-shadow-1',
      traceRunId: 'trace-shadow-1',
      domain: 'HEAL',
      classification: 'HYGIENE',
      assetSlug: 'workstation',
      assetTier: 'TIER2_LOCAL_WORKSTATION',
      actionId: 'prune_buildkit_cache',
      paramsJson: '{"olderThanHours":72}',
      title: '[Shadow Burn-In] Prune Local BuildKit Cache',
      severity: 'MEDIUM',
      confidence: 0.94,
      rcaSummary: 'Shadow dry-run would reclaim stale BuildKit layers.',
      evidenceJson: '{}',
      diffPreview: null,
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '[]',
      status: 'SHADOW_LOGGED',
      createdAt: '2026-11-29T08:50:00Z',
    };

    const approvalsHtml = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('biomed', 'BiomedMaven')]}
        status={null}
        policies={shadowPolicies}
        l4Invariants={[]}
        traces={[]}
        proposals={[wshL3Proposal, shadowDryRunProposal]}
        initialSubView="approvals"
        lastAutoBurnInSweepAt="2026-11-29T08:58:00Z"
        onQueueWshUpgradeProposal={vi.fn().mockResolvedValue(undefined)}
        onApplyBurnInPreset={vi.fn().mockResolvedValue(undefined)}
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(approvalsHtml).toContain('100% SHADOW BURN-IN');
    expect(approvalsHtml).toContain('Shadow Score: 9/10 (90%)');
    expect(approvalsHtml).toContain('All Open: L3 + Shadow (2)');
    expect(approvalsHtml).toContain('WSH DietPi Updates Ready: 3 APT packages');
    expect(approvalsHtml).toContain('[Shadow Burn-In] Prune Local BuildKit Cache');
    expect(approvalsHtml).toContain('Stage DietPi / WSH Upgrade (L3)');

    const policiesHtml = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('biomed', 'BiomedMaven')]}
        status={null}
        policies={shadowPolicies}
        l4Invariants={[]}
        traces={[]}
        proposals={[]}
        initialSubView="policies"
        onApplyBurnInPreset={vi.fn().mockResolvedValue(undefined)}
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(policiesHtml).toContain('burn-in-preset-full-shadow');
    expect(policiesHtml).toContain('100% Shadow Burn-In');
    expect(policiesHtml).toContain('Hybrid Burn-In (Default)');
  });

  it('renders WSH DietPi OS labels and Otto CTA on OttoUpgradeRadarPanel and DietPiHostView', () => {
    const wshRadarSnapshot = makeRadarSnapshot({
      items: [
        {
          id: 'infra:wsh_dietpi_os',
          assetSlug: 'wsh',
          assetName: 'DietPi RPi 5 WSH',
          hostingTarget: 'wsh-host',
          category: 'WSH_DIETPI_OS',
          packageName: 'dietpi-os',
          currentVersion: '9.10.0',
          targetVersion: '9.11.2',
          semverChange: 'INFRA',
          severity: 'MEDIUM',
          stageable: false,
          advisorySummary: 'DietPi OS core release available (9.10.0 -> 9.11.2).',
          evidenceJson: '{}',
          status: 'OPEN',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T08:58:00Z',
          createdAt: '2026-11-29T08:58:00Z',
        },
        {
          id: 'infra:wsh_reboot',
          assetSlug: 'wsh',
          assetName: 'DietPi RPi 5 WSH',
          hostingTarget: 'wsh-host',
          category: 'WSH_REBOOT_REQUIRED',
          packageName: 'wsh-kernel-reboot',
          currentVersion: 'Reboot Pending',
          targetVersion: 'Graceful Reboot',
          semverChange: 'INFRA',
          severity: 'HIGH',
          stageable: false,
          advisorySummary: 'Host flagged /var/run/reboot-required.',
          evidenceJson: '{}',
          status: 'OPEN',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T08:58:00Z',
          createdAt: '2026-11-29T08:58:00Z',
        },
      ],
    });

    const queueRadarHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={wshRadarSnapshot}
        wshUpgradeProposal={null}
        onQueueWshUpgrade={vi.fn()}
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(queueRadarHtml).toContain('DietPi OS Release');
    expect(queueRadarHtml).toContain('WSH Reboot Required');
    expect(queueRadarHtml).toContain('Queue L3 WSH Upgrade');

    const activeWshProposal: OttoProposalRow = {
      id: 'prop-wsh-active',
      traceRunId: 'trace-wsh-active',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'wsh',
      assetTier: 'TIER0_CRITICAL',
      actionId: 'wsh_apt_dist_upgrade',
      paramsJson: '{}',
      title: 'WSH DietPi Updates Ready: 2 APT packages + DietPi OS 9.10.0 -> 9.11.2',
      severity: 'HIGH',
      confidence: 0.96,
      rcaSummary: 'Ready for L3 approval.',
      evidenceJson: '{}',
      diffPreview: null,
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '[]',
      status: 'PENDING_APPROVAL',
      createdAt: '2026-11-29T08:58:00Z',
    };

    const waitingRadarHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={wshRadarSnapshot}
        wshUpgradeProposal={activeWshProposal}
        onQueueWshUpgrade={vi.fn()}
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(waitingRadarHtml).toContain('Otto Approval Waiting →');

    const wshSnap: WshSnapshot = {
      mode: '--full',
      hostname: 'wsh',
      kernel: '6.6.62+rpt-rpi-2712',
      uptime_secs: 86400,
      dietpi_version: '9.10.0',
      dietpi_update_available: '9.11.2',
      reboot_required: false,
      rpi_throttled: '0x0',
      services: { lighttpd: 'active', docker: 'active', cron: 'active', ssh: 'active' },
      listening_ports: [443, 22],
      lighttpd_routes_raw: '',
      containers: [],
      container_stats: [],
      images: [],
      cloudflared: { version_raw: '2026.2.0', recent_logs: '' },
      apt_upgradable_raw: 'openssl/bookworm-security 3.0.15 arm64 [upgradable from: 3.0.14]',
      data_volumes_raw: '',
      docker_df: [],
      release_ledgers: {},
    };

    const dietpiHtml = renderToStaticMarkup(
      <DietPiHostView
        snapshot={wshSnap}
        isLoading={false}
        onRefresh={vi.fn()}
        onTriggerAction={vi.fn()}
        onTriggerReboot={vi.fn()}
        wshUpgradeProposal={activeWshProposal}
        onOpenOttoApprovals={vi.fn()}
        onQueueWshUpgradeInOtto={vi.fn()}
      />
    );
    expect(dietpiHtml).toContain('Update: 9.11.2');
    expect(dietpiHtml).toContain('Otto Waiting for L3 Approval');
    expect(dietpiHtml).toContain('Review in Otto');
  });

  it('renders High-Impact Actionable defaults, 1-click Radar MCP handoff, ownership pills, and collapsed Addressed zippies', () => {
    const ownershipSnapshot = makeRadarSnapshot({
      items: [
        {
          id: 'app:energy:cve:pdfjs-dist',
          assetSlug: 'energy',
          assetName: 'EnergyAnalyzer',
          hostingTarget: 'wsh-docker',
          category: 'NPM_CVE',
          packageName: 'pdfjs-dist',
          currentVersion: '>=5.6.83 <6.2.108',
          targetVersion: null,
          semverChange: 'PATCH',
          severity: 'HIGH',
          stageable: true,
          advisorySummary: 'HIGH prod CVE in direct dependency pdfjs-dist.',
          evidenceJson: JSON.stringify({ ownership: 'direct_prod', isDirect: true }),
          status: 'OPEN',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T10:00:00Z',
          createdAt: '2026-11-29T10:00:00Z',
        },
        {
          id: 'app:energy:cve:sharp',
          assetSlug: 'energy',
          assetName: 'EnergyAnalyzer',
          hostingTarget: 'wsh-docker',
          category: 'NPM_CVE',
          packageName: 'sharp',
          currentVersion: '<=0.35.5-rc.1',
          targetVersion: '0.35.6',
          semverChange: 'MAJOR',
          severity: 'HIGH',
          stageable: false,
          advisorySummary: 'HIGH prod CVE in direct dependency sharp — requires Major upgrade to 0.35.6.',
          evidenceJson: JSON.stringify({ ownership: 'direct_prod', isDirect: true }),
          status: 'OPEN',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T10:00:00Z',
          createdAt: '2026-11-29T10:00:00Z',
        },
        {
          id: 'app:auth:npm:@types/react',
          assetSlug: 'auth',
          assetName: 'PanoramaAuth',
          hostingTarget: 'wsh-docker',
          category: 'NPM_PATCH',
          packageName: '@types/react',
          currentVersion: '19.3.0',
          targetVersion: '19.3.3',
          semverChange: 'PATCH',
          severity: 'LOW',
          stageable: true,
          advisorySummary: 'Safe patch release for direct dev dependency @types/react.',
          evidenceJson: JSON.stringify({ ownership: 'direct_dev', isDirect: true }),
          status: 'OPEN',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T10:00:00Z',
          createdAt: '2026-11-29T10:00:00Z',
        },
        {
          id: 'app:energy:cve:upstream-lib',
          assetSlug: 'energy',
          assetName: 'EnergyAnalyzer',
          hostingTarget: 'wsh-docker',
          category: 'NPM_CVE',
          packageName: 'upstream-lib',
          currentVersion: '<2.0.0',
          targetVersion: null,
          semverChange: 'UPSTREAM',
          severity: 'HIGH',
          stageable: false,
          advisorySummary: 'Upstream third-party transitive library — Report-Only.',
          evidenceJson: JSON.stringify({ ownership: 'transitive_upstream', isDirect: false }),
          status: 'OPEN',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T10:00:00Z',
          createdAt: '2026-11-29T10:00:00Z',
        },
        {
          id: 'infra:wsh_apt:openssl',
          assetSlug: 'wsh',
          assetName: 'DietPi RPi 5 WSH',
          hostingTarget: 'wsh-host',
          category: 'WSH_APT_SECURITY',
          packageName: 'openssl',
          currentVersion: '3.0.14',
          targetVersion: '3.0.15',
          semverChange: 'INFRA',
          severity: 'HIGH',
          stageable: false,
          advisorySummary: 'Upgraded openssl on WSH.',
          evidenceJson: '{}',
          status: 'RESOLVED',
          snoozedUntil: null,
          stagedProposalId: null,
          lastScannedAt: '2026-11-29T10:00:00Z',
          createdAt: '2026-11-29T10:00:00Z',
        },
      ],
    });

    // Default Actionable tab shows ONLY direct prod CVEs (pdfjs-dist + sharp) & hides routine/upstream/addressed!
    const radarHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={ownershipSnapshot}
        onSendRadarItemToMcp={vi.fn()}
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(radarHtml).toContain('High-Impact Actionable (2)');
    expect(radarHtml).toContain('Direct (Prod)');
    expect(radarHtml).toContain('stage-worktree-btn-app:energy:cve:pdfjs-dist');
    expect(radarHtml).toContain('radar-send-mcp-btn-app:energy:cve:sharp');
    expect(radarHtml).not.toContain('radar-item-app:auth:npm:@types/react');
    expect(radarHtml).not.toContain('radar-item-app:energy:cve:upstream-lib');
    // Addressed item hidden behind collapsed zippy by default
    expect(radarHtml).toContain('radar-addressed-zippy');
    expect(radarHtml).toContain('Addressed &amp; Resolved (1)');
    expect(radarHtml).not.toContain('addressed-radar-item-infra:wsh_apt:openssl');

    const devPatchHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={ownershipSnapshot}
        initialViewTab="patches"
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(devPatchHtml).toContain('Direct (Dev)');

    const upstreamHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={ownershipSnapshot}
        initialViewTab="optional"
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(upstreamHtml).toContain('Upstream Library (Report-Only)');
    expect(upstreamHtml).not.toContain('stage-worktree-btn-app:energy:cve:upstream-lib');

    const energyProposal: OttoProposalRow = {
      id: 'prop-energy-pdfjs',
      traceRunId: 'trace-energy-1',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'energy',
      assetTier: 'TIER1_CHILD_APP',
      actionId: 'stage_worktree_patch',
      paramsJson: '{}',
      title: '[Shadow Burn-In] Would Stage Direct Patch for EnergyAnalyzer (pdfjs-dist)',
      severity: 'HIGH',
      confidence: 0.92,
      rcaSummary: '1 directly owned prod CVE detected.',
      evidenceJson: '{}',
      diffPreview: '+ pdfjs-dist [prod]',
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '["DIRECT_PACKAGE_JSON"]',
      status: 'SHADOW_LOGGED',
      createdAt: '2026-11-29T10:00:00Z',
    };

    const verifiedWshProposal: OttoProposalRow = {
      id: 'prop-wsh-verified',
      traceRunId: 'trace-wsh-v1',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'wsh',
      assetTier: 'TIER0_CRITICAL',
      actionId: 'wsh_apt_dist_upgrade',
      paramsJson: '{}',
      title: 'WSH DietPi Updates Ready: 10 APT packages',
      severity: 'MEDIUM',
      confidence: 0.95,
      rcaSummary: 'Completed cleanly.',
      evidenceJson: '{}',
      diffPreview: null,
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '[]',
      status: 'VERIFIED',
      createdAt: '2026-11-29T09:00:00Z',
    };

    const outboxHtml = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('energy', 'EnergyAnalyzer')]}
        status={null}
        policies={[]}
        l4Invariants={[]}
        traces={[]}
        proposals={[energyProposal, verifiedWshProposal]}
        initialSubView="approvals"
        initialHandoffs={[
          {
            id: 'handoff-energy-01',
            proposalId: 'prop-energy-pdfjs',
            traceRunId: 'trace-energy-1',
            appSlug: 'energy',
            category: 'UPGRADE',
            summary: 'Direct prod CVE in pdfjs-dist',
            logsScrubbed: '',
            diffPatch: '+ pdfjs-dist',
            status: 'OPEN',
            createdAt: '2026-11-29T10:01:00Z',
          },
        ]}
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );
    expect(outboxHtml).toContain('otto-mcp-handoff-outbox');
    expect(outboxHtml).toContain('Antigravity MCP Outbox (1 Open)');
    expect(outboxHtml).toContain('handoff-energy-01');
    expect(outboxHtml).toContain('Copy /otto-handoff');
    expect(outboxHtml).toContain('Queued in MCP · Copy Prompt');
    // Verified WSH proposal must be tucked behind collapsed Addressed & History zippy
    expect(outboxHtml).toContain('approvals-addressed-zippy');
    expect(outboxHtml).toContain('Addressed &amp; History (1)');
    expect(outboxHtml).not.toContain('addressed-proposal-prop-wsh-verified');
  });

  it('renders Let Otto Handle It autonomous-simulation cues across Upgrade Radar, Shadow cards, Defense, Ask Otto, HUD, Alerts Drawer, and DietPi Host', () => {
    const cfRadarItem = {
      id: 'infra:cloudflared:version',
      assetSlug: 'wsh',
      assetName: 'Cloudflare Tunnel (cloudflared)',
      hostingTarget: 'wsh-docker-service',
      category: 'CLOUDFLARED',
      packageName: 'cloudflared',
      currentVersion: '2026.11.2',
      targetVersion: '2026.12.0',
      semverChange: 'INFRA',
      severity: 'MEDIUM',
      stageable: false,
      advisorySummary: 'New cloudflared release available (2026.11.2 -> 2026.12.0).',
      evidenceJson: '{}',
      status: 'OPEN',
      snoozedUntil: null,
      stagedProposalId: null,
      lastScannedAt: '2026-12-03T12:00:00Z',
      createdAt: '2026-12-03T12:00:00Z',
    };

    const sslRadarItem = {
      id: 'infra:ssl:wsh.panoramadr.com',
      assetSlug: 'pki',
      assetName: 'Edge TLS / PKI',
      hostingTarget: 'wsh-host',
      category: 'SSL_CERT',
      packageName: 'wsh.panoramadr.com',
      currentVersion: '14d',
      targetVersion: '90d',
      semverChange: 'INFRA',
      severity: 'HIGH',
      stageable: false,
      advisorySummary: 'TLS cert expires in 14d.',
      evidenceJson: '{}',
      status: 'OPEN',
      snoozedUntil: null,
      stagedProposalId: null,
      lastScannedAt: '2026-12-03T12:00:00Z',
      createdAt: '2026-12-03T12:00:00Z',
    };

    const majorCveItem = {
      id: 'app:water:cve:tar',
      assetSlug: 'water',
      assetName: 'WaterAnalyzer',
      hostingTarget: 'wsh-docker',
      category: 'NPM_CVE',
      packageName: 'tar',
      currentVersion: '<=8.0.1',
      targetVersion: '8.1.2',
      semverChange: 'MAJOR',
      severity: 'HIGH',
      stageable: false,
      advisorySummary: 'HIGH prod CVE requiring Major upgrade.',
      evidenceJson: JSON.stringify({ ownership: 'direct_prod', isDirect: true }),
      status: 'OPEN',
      snoozedUntil: null,
      stagedProposalId: null,
      lastScannedAt: '2026-12-03T12:00:00Z',
      createdAt: '2026-12-03T12:00:00Z',
    };

    const stagedPatchItem = {
      id: 'app:water:cve:dompurify',
      assetSlug: 'water',
      assetName: 'WaterAnalyzer',
      hostingTarget: 'wsh-docker',
      category: 'NPM_CVE',
      packageName: 'dompurify',
      currentVersion: '3.4.10',
      targetVersion: '3.4.12',
      semverChange: 'PATCH',
      severity: 'MEDIUM',
      stageable: true,
      advisorySummary: 'Staged verified patch ready.',
      evidenceJson: JSON.stringify({ ownership: 'direct_prod', isDirect: true }),
      status: 'STAGED',
      snoozedUntil: null,
      stagedProposalId: 'prop-water-staged',
      lastScannedAt: '2026-12-03T12:00:00Z',
      createdAt: '2026-12-03T12:00:00Z',
    };

    const stagedPatchProposal: OttoProposalRow = {
      id: 'prop-water-staged',
      traceRunId: 'trace-water-1',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'water',
      assetTier: 'TIER1_CHILD_APP',
      actionId: 'deploy_verified_patch',
      paramsJson: '{"packageName":"dompurify","targetVersion":"3.4.12"}',
      title: 'Verified Patch Ready: WaterAnalyzer (dompurify -> 3.4.12)',
      severity: 'MEDIUM',
      confidence: 0.96,
      rcaSummary: 'Worktree verified.',
      evidenceJson: '{}',
      diffPreview: '+ dompurify 3.4.12',
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '[]',
      status: 'PENDING_APPROVAL',
      createdAt: '2026-12-03T12:00:00Z',
    };

    const rebootRadarItem: OttoUpgradeRadarItemRow = {
      id: 'infra:wsh_reboot',
      assetSlug: 'wsh',
      assetName: 'DietPi RPi 5 WSH',
      hostingTarget: 'wsh-host',
      category: 'WSH_REBOOT_REQUIRED',
      packageName: 'wsh-kernel-reboot',
      currentVersion: 'Reboot Pending',
      targetVersion: 'Graceful Reboot',
      semverChange: 'INFRA',
      severity: 'HIGH',
      stageable: false,
      advisorySummary: 'Host flagged /var/run/reboot-required.',
      evidenceJson: '{}',
      status: 'OPEN',
      snoozedUntil: null,
      stagedProposalId: null,
      lastScannedAt: '2026-12-03T12:00:00Z',
      createdAt: '2026-12-03T12:00:00Z',
    };

    expect(getOttoRadarCueAction(cfRadarItem, [])?.actionId).toBe('upgrade_cloudflared_tunnel');
    expect(getOttoRadarCueAction(sslRadarItem, [])?.actionId).toBe('renew_ssl_cert');
    expect(getOttoRadarCueAction(rebootRadarItem, [])?.actionId).toBe('wsh_reboot_host');
    expect(getOttoRadarCueAction(majorCveItem, [])).toBeNull();
    expect(getOttoRadarCueAction(stagedPatchItem, [stagedPatchProposal])?.actionId).toBe(
      'deploy_verified_patch'
    );

    const radarSnap = makeRadarSnapshot({
      items: [cfRadarItem, sslRadarItem, majorCveItem],
    });
    const radarHtml = renderToStaticMarkup(
      <OttoUpgradeRadarPanel
        snapshot={radarSnap}
        proposals={[stagedPatchProposal]}
        onCueRadarItem={vi.fn()}
        onCueProposal={vi.fn()}
        onSendRadarItemToMcp={vi.fn()}
        onRunScan={vi.fn()}
        onStageItem={vi.fn()}
        onSnoozeItem={vi.fn()}
        onPruneWorktrees={vi.fn()}
        onOpenApprovalQueue={vi.fn()}
        onInspectTrace={vi.fn()}
        onAskOtto={vi.fn()}
      />
    );
    expect(radarHtml).toContain('radar-cue-otto-btn-infra:cloudflared:version');
    expect(radarHtml).toContain('radar-cue-otto-btn-infra:ssl:wsh.panoramadr.com');
    expect(radarHtml).toContain('Let Otto Handle It');
    expect(radarHtml).toContain('radar-send-mcp-btn-app:water:cve:tar');
    expect(radarHtml).not.toContain('radar-cue-otto-btn-app:water:cve:tar');

    const shadowCfProposal: OttoProposalRow = {
      id: 'prop-cf-shadow',
      traceRunId: 'trace-cf-shadow',
      domain: 'UPGRADE',
      classification: 'UPGRADE',
      assetSlug: 'wsh',
      assetTier: 'TIER0_CRITICAL',
      actionId: 'upgrade_cloudflared_tunnel',
      paramsJson: '{}',
      title: '[Shadow Burn-In] Cloudflare Tunnel Update Ready: cloudflared (2026.11.2 -> 2026.12.0)',
      severity: 'MEDIUM',
      confidence: 0.97,
      rcaSummary: 'Shadow dry-run would upgrade cloudflared.',
      evidenceJson: '{}',
      diffPreview: '- cloudflared: 2026.11.2\n+ cloudflared: 2026.12.0',
      rollbackPlanJson: '{}',
      blastRadiusFlagsJson: '["TIER0_CRITICAL"]',
      status: 'SHADOW_LOGGED',
      createdAt: '2026-12-03T12:00:00Z',
    };

    const shadowApprovalsHtml = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('water', 'WaterAnalyzer')]}
        status={null}
        policies={[]}
        l4Invariants={[]}
        traces={[]}
        proposals={[shadowCfProposal]}
        initialSubView="approvals"
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );
    expect(shadowApprovalsHtml).toContain('approvals-cue-otto-prop-cf-shadow');
    expect(shadowApprovalsHtml).toContain('Let Otto Handle It');
    expect(shadowApprovalsHtml).not.toContain('<select');

    const shadowTracesHtml = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('water', 'WaterAnalyzer')]}
        status={null}
        policies={[]}
        l4Invariants={[]}
        traces={[]}
        proposals={[shadowCfProposal]}
        initialSubView="traces"
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );
    expect(shadowTracesHtml).toContain('traces-cue-otto-prop-cf-shadow');

    const defenseShadowProposal: OttoProposalRow = {
      ...shadowCfProposal,
      id: 'prop-def-shadow',
      domain: 'DEFENSE',
      actionId: 'apply_cf_temp_challenge',
      assetSlug: 'parakith.com',
      assetTier: 'TIER2_EXTERNAL_EDGE',
      title: '[Shadow Burn-In] Temporary 60m Managed Challenge',
    };
    const defenseHtml = renderToStaticMarkup(
      <OttoDefensePanel
        overview={{
          cfConfigured: true,
          exposureProfile: {
            strictPrivateHosts: ['wsh.panoramadr.com'],
            publicWebHosts: ['parakith.com'],
            apexMonitorHosts: ['panoramadr.com'],
            activeBasePaths: ['/auth', '/water'],
            lanOnlyAppliances: ['ui.panoramadr.com'],
            wshStackSummary: 'Next.js 16 + SQLite WAL',
            publicWebStackSummary: 'CF Pages + D1',
            zeroWanPortForwards: true,
          },
          activeLeases: [],
          leaseHistory: [],
          droppedNoise24h: {
            totalEvents: 0,
            absentStack: 0,
            edgeBlockedZeroOrigin: 0,
            static404Crawler: 0,
            wanDefaultDeny: 0,
            totalRequests: 0,
          },
          recentDroppedNoise: [],
          defenseProposals: [defenseShadowProposal],
        }}
        onRefreshDefense={vi.fn().mockResolvedValue(undefined)}
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );
    expect(defenseHtml).toContain('defense-cue-otto-prop-def-shadow');
    expect(defenseHtml).toContain('Let Otto Handle It');

    const askHtml = renderToStaticMarkup(
      <AskOttoPanel
        apps={[]}
        runtimeState="IDLE"
        geminiConfigured={true}
        proposals={[shadowCfProposal]}
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onInspectTrace={vi.fn()}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
      />
    );
    expect(askHtml).not.toContain('<select');

    const hudQueueHtml = renderToStaticMarkup(
      <PriorityAttentionQueue
        incidents={[]}
        isInitialSyncComplete={true}
        pendingOttoProposals={[stagedPatchProposal]}
        onAction={vi.fn()}
        onOpenOttoApprovals={vi.fn()}
        onCueOttoProposal={vi.fn()}
      />
    );
    expect(hudQueueHtml).toContain('hud-cue-otto-prop-water-staged');
    expect(hudQueueHtml).toContain('Let Otto Handle It');

    const drawerHtml = renderToStaticMarkup(
      <AlertsInboxDrawer
        isOpen={true}
        onClose={vi.fn()}
        alerts={[]}
        pendingOttoProposals={[stagedPatchProposal]}
        onOpenOttoApprovals={vi.fn()}
        onCueOttoProposal={vi.fn()}
      />
    );
    expect(drawerHtml).toContain('alerts-cue-otto-prop-water-staged');
    expect(drawerHtml).toContain('Let Otto Handle It');

    const dietpiSnap: WshSnapshot = {
      mode: '--fast',
      hostname: 'wsh',
      kernel: '6.6.62',
      uptime_secs: 1000,
      dietpi_version: '9.10.0',
      dietpi_update_available: '9.11.2',
      reboot_required: false,
      rpi_throttled: '0x0',
      services: {},
      listening_ports: [],
      lighttpd_routes_raw: '',
      containers: [],
      container_stats: [],
      images: [],
      cloudflared: {},
      apt_upgradable_raw: 'openssl/bookworm-security 3.0.15 arm64 [upgradable from: 3.0.14]',
      data_volumes_raw: '',
      docker_df: [],
      release_ledgers: {},
    };
    const dietpiCueHtml = renderToStaticMarkup(
      <DietPiHostView
        snapshot={dietpiSnap}
        isLoading={false}
        onRefresh={vi.fn()}
        onTriggerAction={vi.fn()}
        onTriggerReboot={vi.fn()}
        wshUpgradeProposal={shadowCfProposal}
        onOpenOttoApprovals={vi.fn()}
        onCueOttoProposal={vi.fn()}
      />
    );
    expect(dietpiCueHtml).toContain('dietpi-cue-otto-wsh-btn');
    expect(dietpiCueHtml).toContain('Let Otto Handle It');
  });

  it('renders L2_AUTO options for every Otto action including deploy_verified_patch and WSH Guardrails quick controls', () => {
    const policies: OttoPolicyRow[] = [
      {
        actionId: 'upgrade_cloudflared_tunnel',
        label: 'Cloudflare Tunnel (cloudflared) Upgrade',
        domain: 'UPGRADE',
        assetTier: 'TIER0_CRITICAL',
        mode: 'L3_APPROVAL',
        maxAllowedMode: 'L2_AUTO',
        cooldownSecs: 3600,
        description: 'Pull and roll out the latest cloudflared container on wsh.panoramadr.com.',
        shadowRunsCount: 0,
        shadowAgreedCount: 0,
        updatedAt: '2026-12-05T08:00:00Z',
      },
      {
        actionId: 'deploy_verified_patch',
        label: 'Production App Rollout (deploy-docker.ps1)',
        domain: 'UPGRADE',
        assetTier: 'TIER1_CHILD_APP',
        mode: 'L3_APPROVAL',
        maxAllowedMode: 'L2_AUTO',
        cooldownSecs: 600,
        description: 'Deploy a verified patch release to WSH.',
        shadowRunsCount: 0,
        shadowAgreedCount: 0,
        updatedAt: '2026-12-05T08:00:00Z',
      },
    ];

    const html = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('water', 'WaterAnalyzer')]}
        status={null}
        policies={policies}
        l4Invariants={[]}
        traces={[]}
        proposals={[]}
        initialSubView="policies"
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(html).toContain('Ceiling: L2_AUTO');
    expect(html).toContain('L2 Auto (Full Autonomous)');
    expect(html).toContain('policy-wsh-guardrails-card');
    expect(html).toContain('policy-wsh-maint-window-toggle');
    expect(html).toContain('policy-wsh-high-risk-escalate-toggle');
    expect(html).toContain('policy-auto-stage-npm-patches-toggle');
    expect(html).not.toContain('<select');
  });

  it('renders WSH Autonomous Maintenance Window & high-risk escalation guardrails in SettingsView and WSH L2 policies in OttoAgentView', () => {
    const settingsHtml = renderToStaticMarkup(
      <ThemeProvider initialTheme="dark">
        <SettingsView initialTab="sync" />
      </ThemeProvider>
    );
    expect(settingsHtml).toContain('WSH Autonomous Maintenance Window');
    expect(settingsHtml).toContain('wsh-maint-window-toggle');
    expect(settingsHtml).toContain('wsh-escalate-high-risk-toggle');
    expect(settingsHtml).toContain('auto-stage-npm-patches-toggle');
    expect(settingsHtml).toContain('02:00');
    expect(settingsHtml).toContain('04:00');
    expect(settingsHtml).not.toContain('<select');

    const policies: OttoPolicyRow[] = [
      {
        actionId: 'wsh_apt_dist_upgrade',
        label: 'WSH DietPi APT Upgrade / Reboot',
        domain: 'UPGRADE',
        assetTier: 'TIER0_CRITICAL',
        mode: 'L2_AUTO',
        maxAllowedMode: 'L2_AUTO',
        cooldownSecs: 3600,
        description: 'Apply routine/security Debian APT packages on WSH.',
        shadowRunsCount: 0,
        shadowAgreedCount: 0,
        updatedAt: '2026-12-05T08:00:00Z',
      },
      {
        actionId: 'upgrade_cloudflared_tunnel',
        label: 'Cloudflare Tunnel (cloudflared) Upgrade',
        domain: 'UPGRADE',
        assetTier: 'TIER0_CRITICAL',
        mode: 'L2_AUTO',
        maxAllowedMode: 'L2_AUTO',
        cooldownSecs: 3600,
        description: 'Pull and roll out the latest cloudflared container.',
        shadowRunsCount: 0,
        shadowAgreedCount: 0,
        updatedAt: '2026-12-05T08:00:00Z',
      },
      {
        actionId: 'run_gfs_backup',
        label: 'Automated GFS Database Backup',
        domain: 'HEAL',
        assetTier: 'TIER1_CHILD_APP',
        mode: 'L2_AUTO',
        maxAllowedMode: 'L2_AUTO',
        cooldownSecs: 3600,
        description: 'Execute BackupManager.ps1 -AutomatedRun when daily GFS backup is missed or failed.',
        shadowRunsCount: 0,
        shadowAgreedCount: 0,
        updatedAt: '2026-12-13T10:30:00Z',
      },
    ];
    const policyHtml = renderToStaticMarkup(
      <OttoAgentView
        apps={[makeDiscoveredApp('water', 'WaterAnalyzer')]}
        status={null}
        policies={policies}
        l4Invariants={[]}
        traces={[]}
        proposals={[]}
        initialSubView="policies"
        onRefreshOtto={vi.fn().mockResolvedValue(undefined)}
        onToggleKillSwitch={vi.fn().mockResolvedValue(undefined)}
        onAbortStep={vi.fn().mockResolvedValue(undefined)}
        onResetCircuitBreaker={vi.fn().mockResolvedValue(undefined)}
        onUpdatePolicyMode={vi.fn().mockResolvedValue(undefined)}
        onDecideProposal={vi.fn().mockResolvedValue(undefined)}
      />
    );
    expect(policyHtml).toContain('WSH DietPi APT Upgrade / Reboot');
    expect(policyHtml).toContain('Cloudflare Tunnel (cloudflared) Upgrade');
    expect(policyHtml).toContain('Automated GFS Database Backup');
    expect(policyHtml).toContain('Ceiling: L2_AUTO');
    expect(policyHtml).not.toContain('<select');
  });
});
