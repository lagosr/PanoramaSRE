import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { OttoUpgradeRadarPanel } from '../../components/agent/OttoUpgradeRadarPanel';
import { OttoAgentView } from '../../components/agent/OttoAgentView';
import { McpBridgeBanner } from '../../components/local-dev/McpBridgeBanner';
import { FleetAppCard } from '../../components/hud/FleetAppCard';
import { ReleaseFleetRail } from '../../components/releases/ReleaseFleetRail';
import type {
  DiscoveredApp,
  McpBridgeStatus,
  OttoProposalRow,
  OttoUpgradeRadarSnapshot,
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
  it('renders stageable patches with Stage in Worktree Now and enforces Report-Only on Major/Minor items', () => {
    const html = renderToStaticMarkup(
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

    expect(html).toContain('Full-Stack Upgrade Radar');
    expect(html).toContain('Stage in Worktree Now');
    expect(html).toContain('stage-worktree-btn-app:biomed:npm:zod');
    // Major update MUST be Report-Only with zero auto-stage button
    expect(html).toContain('Report-Only (MAJOR)');
    expect(html).not.toContain('stage-worktree-btn-app:biomed:npm:next');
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
});
