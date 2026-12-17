import React, { useMemo, useState } from 'react';
import { CustomSelect, StatusBadge } from '@lagosr/panorama-ui-kit';
import {
  AlertTriangle,
  Battery,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Cpu,
  GitBranch,
  HardDrive,
  Loader2,
  Lock,
  PackageCheck,
  RefreshCw,
  Send,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  OttoContextSeed,
  OttoHandoffPacketRow,
  OttoPolicyRow,
  OttoProposalRow,
  OttoUpgradeRadarItemRow,
  OttoUpgradeRadarSnapshot,
  OttoWorkstationGuardrails,
  WorktreeStagingResult,
} from '../../lib/types';
import { formatRelativeTime } from '../../lib/formatters';
import { SnoozeSplitButton } from '../security/SnoozeSplitButton';
import { OttoIcon } from './OttoAvatar';

export type RadarViewTab = 'actionable' | 'patches' | 'optional';

interface OttoUpgradeRadarPanelProps {
  snapshot: OttoUpgradeRadarSnapshot | null;
  loading?: boolean;
  scanning?: boolean;
  stagingItemId?: string | null;
  cueingRadarItemId?: string | null;
  killSwitchActive?: boolean;
  lastStagingResult?: WorktreeStagingResult | null;
  wshUpgradeProposal?: OttoProposalRow | null;
  proposals?: OttoProposalRow[];
  queuedHandoffs?: OttoHandoffPacketRow[];
  sendingRadarHandoffId?: string | null;
  copiedHandoffId?: string | null;
  policies?: OttoPolicyRow[];
  circuitBreakerTripped?: boolean;
  nowHourOverride?: number;
  initialViewTab?: RadarViewTab;
  onQueueWshUpgrade?: () => void;
  onCueRadarItem?: (item: OttoUpgradeRadarItemRow) => void;
  onCueProposal?: (proposal: OttoProposalRow) => void;
  onSendRadarItemToMcp?: (item: OttoUpgradeRadarItemRow) => void;
  onCopyHandoffCommand?: (pkt: OttoHandoffPacketRow) => void;
  onRunScan: (includeWshApt: boolean) => void;
  onStageItem: (item: OttoUpgradeRadarItemRow) => void;
  onSnoozeItem: (itemId: string, days: number) => void;
  onPruneWorktrees: () => void;
  onOpenApprovalQueue: () => void;
  onInspectTrace: (traceRunId: string) => void;
  onAskOtto: (seed: OttoContextSeed) => void;
  onOpenGuardrailSettings?: () => void;
}

export interface OttoRadarCueAction {
  actionId: string;
  label: string;
  confirmTitle: string;
  confirmDescription: string;
  assetTier: 'TIER0_CRITICAL' | 'TIER1_CHILD_APP' | 'TIER2_EXTERNAL_EDGE';
  existingProposal?: OttoProposalRow;
}

/**
 * Resolves whether an Upgrade Radar item can be directly cued for Otto to execute
 * (simulating autonomous mode under operator confirmation + Policy Kernel guardrails).
 * L4-03 Major/Minor bumps and upstream transitive CVEs return null (Antigravity MCP only).
 */
export function getOttoRadarCueAction(
  item: OttoUpgradeRadarItemRow,
  proposals: OttoProposalRow[] = []
): OttoRadarCueAction | null {
  const findOpen = (actionId: string, slug: string) =>
    proposals.find(
      (p) =>
        p.actionId === actionId &&
        p.assetSlug.toLowerCase() === slug.toLowerCase() &&
        (p.status === 'PENDING_APPROVAL' || p.status === 'SHADOW_LOGGED')
    );

  if (item.status === 'OPEN') {
    if (item.category === 'CLOUDFLARED') {
      const existing = findOpen('upgrade_cloudflared_tunnel', 'wsh');
      return {
        actionId: 'upgrade_cloudflared_tunnel',
        label: 'Let Otto Handle It',
        assetTier: 'TIER0_CRITICAL',
        existingProposal: existing,
        confirmTitle: `Let Otto Handle It: Upgrade cloudflared (${item.currentVersion ?? '?'} -> ${item.targetVersion ?? 'latest'})`,
        confirmDescription:
          'Otto will run compiled `upgrade_cloudflared_tunnel` (`deploy-cloudflare-tunnel.ps1 -Update`) under the WshRemoteMutation lock, stream live output in Tier A Console Dock, refresh WSH telemetry, and verify the running `cloudflared` version.',
      };
    }

    if (
      item.category === 'WSH_APT_SECURITY' ||
      item.category === 'WSH_APT_STANDARD' ||
      item.category === 'WSH_DIETPI_OS'
    ) {
      const existing = findOpen('wsh_apt_dist_upgrade', 'wsh');
      return {
        actionId: 'wsh_apt_dist_upgrade',
        label: 'Let Otto Handle It',
        assetTier: 'TIER0_CRITICAL',
        existingProposal: existing,
        confirmTitle: `Let Otto Handle It: WSH DietPi APT Upgrade (${item.packageName})`,
        confirmDescription:
          'Otto will run compiled `wsh_apt_dist_upgrade` (`apt-get update && apt-get -y dist-upgrade`) on wsh.panoramadr.com under the WshRemoteMutation lock, stream live output in Tier A Console Dock, and verify `/var/run/reboot-required`.',
      };
    }

    if (item.category === 'SSL_CERT') {
      const existing = findOpen('renew_ssl_cert', 'pki');
      return {
        actionId: 'renew_ssl_cert',
        label: 'Let Otto Handle It',
        assetTier: 'TIER2_EXTERNAL_EDGE',
        existingProposal: existing,
        confirmTitle: `Let Otto Handle It: Renew & Deploy TLS Certificate (${item.packageName})`,
        confirmDescription:
          'Otto will run compiled `renew_ssl_cert` (`Get-SSLCerts.ps1 -Unattended`) under the WshRemoteMutation lock, stream live output in Tier A Console Dock, and verify live TLS certificate deployment.',
      };
    }

    if (item.category === 'WSH_REBOOT_REQUIRED') {
      const existing = findOpen('wsh_reboot_host', 'wsh');
      return {
        actionId: 'wsh_reboot_host',
        label: 'Let Otto Reboot Host',
        assetTier: 'TIER0_CRITICAL',
        existingProposal: existing,
        confirmTitle: 'Let Otto Handle It: Graceful WSH DietPi Reboot',
        confirmDescription:
          'Otto will run compiled `wsh_reboot_host` (`nohup reboot`) on wsh.panoramadr.com under the WshRemoteMutation lock, poll WSH recovery via `fetch_wsh_snapshot`, and verify `/var/run/reboot-required` clears.',
      };
    }
  }

  if (item.status === 'STAGED') {
    const existing =
      (item.stagedProposalId
        ? proposals.find(
            (p) =>
              p.id === item.stagedProposalId &&
              (p.status === 'PENDING_APPROVAL' || p.status === 'SHADOW_LOGGED')
          )
        : undefined) ?? findOpen('deploy_verified_patch', item.assetSlug);

    if (existing) {
      return {
        actionId: 'deploy_verified_patch',
        label: 'Let Otto Deploy Patch',
        assetTier: 'TIER1_CHILD_APP',
        existingProposal: existing,
        confirmTitle: `Let Otto Handle It: Deploy Verified Patch (${item.assetName} · ${item.packageName})`,
        confirmDescription:
          'Otto will apply the worktree-verified patch cleanly, commit through repository pre-commit hooks, run `deploy-docker.ps1`, and verify post-deploy health.',
      };
    }
  }

  return null;
}

const CATEGORY_LABELS: Record<string, string> = {
  NPM_CVE: 'npm Security CVE',
  NPM_PATCH: 'Safe Patch',
  NPM_MINOR_MAJOR: 'Minor / Major (Report-Only)',
  SUITE_SYNC: 'Suite Package Sync',
  NODE_BASE: 'Node Base Image',
  WSH_APT_SECURITY: 'WSH APT Security',
  WSH_APT_STANDARD: 'WSH APT Standard',
  WSH_DIETPI_OS: 'DietPi OS Release',
  WSH_REBOOT_REQUIRED: 'WSH Reboot Required',
  CLOUDFLARED: 'Cloudflare Tunnel',
  SSL_CERT: 'SSL Certificate',
};

const KNOWN_DEV_PACKAGE_PREFIXES = [
  '@types/',
  '@testing-library/',
  '@vitejs/',
  '@tailwindcss/',
  'eslint',
  'vitest',
  'jsdom',
  'typescript',
  'tailwindcss',
  'postcss',
];

const HIGH_IMPACT_INFRA_CATEGORIES = new Set([
  'WSH_APT_SECURITY',
  'WSH_APT_STANDARD',
  'WSH_DIETPI_OS',
  'WSH_REBOOT_REQUIRED',
  'CLOUDFLARED',
  'SSL_CERT',
  'SUITE_SYNC',
  'NODE_BASE',
]);

type DependencyOwnership = 'direct_prod' | 'direct_dev' | 'transitive_upstream' | null;

export function parseItemOwnership(item: OttoUpgradeRadarItemRow): DependencyOwnership {
  if (!['NPM_CVE', 'NPM_PATCH', 'NPM_MINOR_MAJOR'].includes(item.category)) {
    return null;
  }
  try {
    const parsed = JSON.parse(item.evidenceJson || '{}') as {
      ownership?: string;
      isDirect?: boolean;
    };
    if (
      parsed.ownership === 'direct_prod' ||
      parsed.ownership === 'direct_dev' ||
      parsed.ownership === 'transitive_upstream'
    ) {
      return parsed.ownership;
    }
    if (parsed.isDirect === false) return 'transitive_upstream';
  } catch {
    // ignore malformed evidence json
  }
  const lowerPkg = item.packageName.toLowerCase();
  if (KNOWN_DEV_PACKAGE_PREFIXES.some((p) => lowerPkg.startsWith(p))) {
    return 'direct_dev';
  }
  return 'direct_prod';
}

export function isHighImpactActionableRadarItem(item: OttoUpgradeRadarItemRow): boolean {
  if (item.category === 'NPM_CVE') {
    return parseItemOwnership(item) !== 'transitive_upstream';
  }
  return HIGH_IMPACT_INFRA_CATEGORIES.has(item.category);
}

const HIGH_RISK_APT_PREFIXES = [
  'linux-image',
  'linux-headers',
  'raspberrypi-kernel',
  'raspi-firmware',
  'docker',
  'containerd',
  'lighttpd',
  'openssh',
  'libc6',
  'systemd',
  'iptables',
  'nftables',
  'openssl',
];

export function formatMaintenanceWindow(guardrails: OttoWorkstationGuardrails): string {
  const start = Math.min(23, Math.max(0, Math.floor(guardrails.wshMaintenanceStartHour ?? 2)));
  const end = Math.min(23, Math.max(0, Math.floor(guardrails.wshMaintenanceEndHour ?? 4)));
  return `${String(start).padStart(2, '0')}:00–${String(end).padStart(2, '0')}:00`;
}

export function isWithinMaintenanceWindow(
  guardrails: OttoWorkstationGuardrails,
  localHour: number
): boolean {
  if (!guardrails.wshMaintenanceWindowEnabled) return true;
  const start = Math.min(23, Math.max(0, Math.floor(guardrails.wshMaintenanceStartHour ?? 2)));
  const end = Math.min(23, Math.max(0, Math.floor(guardrails.wshMaintenanceEndHour ?? 4)));
  if (start === end) return true;
  if (start < end) {
    return localHour >= start && localHour < end;
  }
  return localHour >= start || localHour < end;
}

export interface OttoMaintenanceScheduleInfo {
  actionId: string;
  state: 'deferred_window' | 'in_window';
  windowLabel: string;
  badgeLabel: string;
  note: string;
}

function isAptItemHighRisk(item: OttoUpgradeRadarItemRow): boolean {
  try {
    const parsed = JSON.parse(item.evidenceJson || '{}') as { highRisk?: boolean };
    if (typeof parsed.highRisk === 'boolean') {
      return parsed.highRisk;
    }
  } catch {
    // ignore malformed evidence json
  }
  const lower = item.packageName.trim().toLowerCase();
  return lower.length > 0 && HIGH_RISK_APT_PREFIXES.some((p) => lower.startsWith(p));
}

export function getOttoMaintenanceScheduleInfo(
  item: OttoUpgradeRadarItemRow,
  policies: OttoPolicyRow[] = [],
  guardrails?: OttoWorkstationGuardrails,
  killSwitchActive = false,
  circuitBreakerTripped = false,
  nowHour = new Date().getHours()
): OttoMaintenanceScheduleInfo | null {
  if (
    item.status !== 'OPEN' ||
    !guardrails ||
    killSwitchActive ||
    circuitBreakerTripped
  ) {
    return null;
  }

  let actionId: string | null = null;
  if (item.category === 'CLOUDFLARED') {
    actionId = 'upgrade_cloudflared_tunnel';
  } else if (item.category === 'WSH_REBOOT_REQUIRED') {
    actionId = 'wsh_reboot_host';
  } else if (item.category === 'WSH_APT_SECURITY' || item.category === 'WSH_APT_STANDARD') {
    if (guardrails.wshEscalateHighRiskApt && isAptItemHighRisk(item)) {
      return null;
    }
    actionId = 'wsh_apt_dist_upgrade';
  } else if (item.category === 'WSH_DIETPI_OS') {
    if (guardrails.wshEscalateHighRiskApt) {
      return null;
    }
    actionId = 'wsh_apt_dist_upgrade';
  }

  if (!actionId) return null;
  const pol = policies.find((p) => p.actionId === actionId);
  if (!pol || pol.mode !== 'L2_AUTO') {
    return null;
  }

  const windowLabel = formatMaintenanceWindow(guardrails);
  const inWindow = isWithinMaintenanceWindow(guardrails, nowHour);
  if (inWindow || !guardrails.wshMaintenanceWindowEnabled) {
    return {
      actionId,
      state: 'in_window',
      windowLabel,
      badgeLabel: 'Otto L2 · Running Next Sweep',
      note: 'Inside WSH maintenance window — Otto will execute autonomously on the next steady-state sweep (Pushover alert suppressed).',
    };
  }

  return {
    actionId,
    state: 'deferred_window',
    windowLabel,
    badgeLabel: `Scheduled ${windowLabel} (Otto L2)`,
    note: `Otto owns this under L2_AUTO — queued for ${windowLabel} local maintenance window (Pushover alert suppressed).`,
  };
}

function severityVariant(sev: string): 'danger' | 'warning' | 'info' | 'neutral' {
  switch (sev.toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'danger';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
      return 'info';
    default:
      return 'neutral';
  }
}

export const OttoUpgradeRadarPanel: React.FC<OttoUpgradeRadarPanelProps> = ({
  snapshot,
  loading = false,
  scanning = false,
  stagingItemId = null,
  cueingRadarItemId = null,
  killSwitchActive = false,
  lastStagingResult = null,
  wshUpgradeProposal = null,
  proposals = [],
  queuedHandoffs = [],
  sendingRadarHandoffId = null,
  copiedHandoffId = null,
  policies = [],
  circuitBreakerTripped = false,
  nowHourOverride,
  initialViewTab = 'actionable',
  onQueueWshUpgrade,
  onCueRadarItem,
  onCueProposal,
  onSendRadarItemToMcp,
  onCopyHandoffCommand,
  onRunScan,
  onStageItem,
  onSnoozeItem,
  onPruneWorktrees,
  onOpenApprovalQueue,
  onInspectTrace,
  onAskOtto,
  onOpenGuardrailSettings,
}) => {
  const [viewTab, setViewTab] = useState<RadarViewTab>(initialViewTab);
  const [assetFilter, setAssetFilter] = useState<string>('ALL');
  const [showAddressedZippy, setShowAddressedZippy] = useState(false);

  const items = snapshot?.items ?? [];

  const { openActionable, openPatches, openOptional, addressedItems } = useMemo(() => {
    const actionable: OttoUpgradeRadarItemRow[] = [];
    const patches: OttoUpgradeRadarItemRow[] = [];
    const optional: OttoUpgradeRadarItemRow[] = [];
    const addressed: OttoUpgradeRadarItemRow[] = [];

    for (const item of items) {
      if (item.status === 'STAGED' || item.status === 'SNOOZED' || item.status === 'RESOLVED') {
        addressed.push(item);
        continue;
      }
      if (item.status !== 'OPEN') continue;
      if (isHighImpactActionableRadarItem(item)) {
        actionable.push(item);
      } else if (item.category === 'NPM_PATCH') {
        patches.push(item);
      } else {
        optional.push(item);
      }
    }
    return {
      openActionable: actionable,
      openPatches: patches,
      openOptional: optional,
      addressedItems: addressed,
    };
  }, [items]);

  const activePool = useMemo(() => {
    if (viewTab === 'actionable') return openActionable;
    if (viewTab === 'patches') return openPatches;
    return openOptional;
  }, [viewTab, openActionable, openPatches, openOptional]);

  const assetOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of activePool) {
      if (!map.has(item.assetSlug)) {
        map.set(item.assetSlug, item.assetName);
      }
    }
    return [
      { value: 'ALL', label: 'All Assets & Infra' },
      ...Array.from(map.entries()).map(([slug, name]) => ({
        value: slug,
        label: `${name} (${slug})`,
      })),
    ];
  }, [activePool]);

  const filteredItems = useMemo(() => {
    return activePool.filter((item) => assetFilter === 'ALL' || item.assetSlug === assetFilter);
  }, [activePool, assetFilter]);

  const filteredAddressed = useMemo(() => {
    return addressedItems.filter((item) => assetFilter === 'ALL' || item.assetSlug === assetFilter);
  }, [addressedItems, assetFilter]);

  const addressedCounts = useMemo(() => {
    let staged = 0;
    let snoozed = 0;
    let resolved = 0;
    for (const item of filteredAddressed) {
      if (item.status === 'STAGED') staged += 1;
      else if (item.status === 'SNOOZED') snoozed += 1;
      else if (item.status === 'RESOLVED') resolved += 1;
    }
    return { staged, snoozed, resolved };
  }, [filteredAddressed]);

  const groupedByAsset = useMemo(() => {
    const groups = new Map<string, { assetName: string; hostingTarget: string; rows: OttoUpgradeRadarItemRow[] }>();
    for (const row of filteredItems) {
      const existing = groups.get(row.assetSlug);
      if (existing) {
        existing.rows.push(row);
      } else {
        groups.set(row.assetSlug, {
          assetName: row.assetName,
          hostingTarget: row.hostingTarget,
          rows: [row],
        });
      }
    }
    return Array.from(groups.entries());
  }, [filteredItems]);

  const resources = snapshot?.resources;
  const verdict = snapshot?.guardrailVerdict;
  const summary = snapshot?.summary;
  const guardrails = snapshot?.guardrails;
  const effectiveNowHour = nowHourOverride ?? new Date().getHours();

  const scheduleByItemId = useMemo(() => {
    const map = new Map<string, OttoMaintenanceScheduleInfo>();
    for (const item of openActionable) {
      const info = getOttoMaintenanceScheduleInfo(
        item,
        policies,
        guardrails,
        killSwitchActive,
        circuitBreakerTripped,
        effectiveNowHour
      );
      if (info) {
        map.set(item.id, info);
      }
    }
    return map;
  }, [openActionable, policies, guardrails, killSwitchActive, circuitBreakerTripped, effectiveNowHour]);

  const deferredScheduledItems = useMemo(
    () =>
      openActionable.filter(
        (item) => scheduleByItemId.get(item.id)?.state === 'deferred_window'
      ),
    [openActionable, scheduleByItemId]
  );

  const prodCveCount = openActionable.filter((i) => i.category === 'NPM_CVE').length;
  const infraActionableCount = openActionable.length - prodCveCount;

  const buildAskSeed = (item: OttoUpgradeRadarItemRow): OttoContextSeed => ({
    kind: 'upgrade_item',
    entityId: item.id,
    originView: 'agent',
    title: `Upgrade Radar: ${item.assetName} · ${item.packageName}`,
    severity: item.severity,
    summary: item.advisorySummary,
    metadata: {
      appSlug: item.assetSlug,
      category: item.category,
      packageName: item.packageName,
      currentVersion: item.currentVersion,
      targetVersion: item.targetVersion,
      semverChange: item.semverChange,
      stageable: item.stageable,
    },
    starterPrompts: item.stageable
      ? [
          `Summarize the changelog & risk for ${item.packageName} (${item.currentVersion ?? '?'} -> ${item.targetVersion ?? '?'})`,
          `Should we stage ${item.packageName} in an isolated worktree now?`,
          `Does this patch affect any PanoramaDrSuite runtime contracts or native binaries?`,
        ]
      : [
          `Explain breaking changes for ${item.packageName} (${item.currentVersion ?? '?'} -> ${item.targetVersion ?? '?'})`,
          `Should we snooze this ${item.semverChange} update or create an Antigravity handoff packet?`,
          `Summarize operational risk if we defer this update for 30 days.`,
        ],
  });

  return (
    <div className="space-y-4">
      {/* Top Control & Telemetry Strip */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 shadow-sm space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <PackageCheck className="w-4 h-4 text-[var(--color-brand-text)] shrink-0" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Full-Stack Upgrade Radar &amp; Isolated Worktree Staging
              </h2>
              {verdict && (
                <StatusBadge
                  label={verdict.allowed ? 'Worktree Sandbox Ready' : 'Worktree Deferred (Guardrail)'}
                  variant={verdict.allowed ? 'success' : 'warning'}
                />
              )}
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Defaults strictly to <strong>High-Impact Actionable</strong> issues: direct production runtime CVEs (<code className="font-mono">npm audit --omit=dev</code>), WSH APT/DietPi OS, <code className="font-mono">cloudflared</code>, SSL expiry, and <code className="font-mono">Sync-SuitePackages</code> drift. Routine version bumps stay in optional tabs, and addressed items tuck behind a collapsible zippy.
            </p>
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
            <button
              type="button"
              onClick={() => onRunScan(true)}
              disabled={scanning || loading}
              className="btn-primary text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              data-testid="run-upgrade-radar-btn"
            >
              {scanning ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
              <span>{scanning ? 'Scanning Fleet...' : 'Run Radar Scan'}</span>
            </button>

            <button
              type="button"
              onClick={onPruneWorktrees}
              disabled={scanning}
              className="btn-secondary text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              title="Prune stale isolated worktrees under %LOCALAPPDATA%"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Prune Worktrees</span>
            </button>

            {(summary?.stagedVerifiedPatches ?? 0) > 0 && (
              <button
                type="button"
                onClick={onOpenApprovalQueue}
                className="btn-tonal text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Review {summary?.stagedVerifiedPatches} Verified Patch{summary?.stagedVerifiedPatches === 1 ? '' : 'es'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Summary Metrics & Live Workstation Guardrail Readout */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5 text-xs tabular-nums">
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">High-Impact Actionable</div>
            <div
              className={`text-base font-bold ${
                openActionable.length > 0
                  ? 'text-rose-700 dark:text-rose-400'
                  : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {openActionable.length}
            </div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Direct Prod CVEs</div>
            <div
              className={`text-base font-bold ${
                prodCveCount > 0
                  ? 'text-rose-700 dark:text-rose-400'
                  : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {prodCveCount}
            </div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">WSH Infra / SSL / Sync</div>
            <div className="text-base font-bold text-amber-700 dark:text-amber-400">
              {infraActionableCount}
            </div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Verified Patches Ready</div>
            <div className="text-base font-bold text-sky-700 dark:text-sky-400">
              {summary?.stagedVerifiedPatches ?? 0}
            </div>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 col-span-2 flex items-center justify-between gap-2">
            <div className="space-y-0.5 min-w-0">
              <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                <Cpu className="w-3 h-3" />
                <span>Workstation Guardrails</span>
              </div>
              {resources ? (
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  <span className="inline-flex items-center gap-1">
                    <Battery className="w-3 h-3" />
                    {resources.onBattery ? `Battery ${resources.batteryPercent ?? '?'}%` : 'AC Power'}
                  </span>
                  <span>CPU {resources.cpuPercent.toFixed(0)}%</span>
                  <span className="inline-flex items-center gap-1">
                    <HardDrive className="w-3 h-3" />
                    {resources.freeDiskGb.toFixed(0)} GB free
                  </span>
                  <span>WT: {resources.activeWorktreesCount} ({resources.worktreesDiskMb.toFixed(1)} MB)</span>
                </div>
              ) : (
                <div className="text-[11px] text-slate-400">Probing workstation telemetry...</div>
              )}
            </div>
            {onOpenGuardrailSettings && (
              <button
                type="button"
                onClick={onOpenGuardrailSettings}
                className="btn-ghost text-[11px] px-2 py-1 whitespace-nowrap flex-shrink-0"
              >
                Tune
              </button>
            )}
          </div>
        </div>

        {/* Guardrail Deferral Notice */}
        {verdict && !verdict.allowed && (
          <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
            <div>
              <div className="font-semibold">Workstation Resource Guardrails Active — Worktree Staging Deferred</div>
              <ul className="list-disc list-inside mt-0.5 space-y-0.5">
                {verdict.deferReasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {/* Otto L2 Auto Maintenance Window Queue Banner */}
        {deferredScheduledItems.length > 0 && guardrails && (
          <div
            data-testid="otto-maintenance-deferred-banner"
            className="p-3 rounded-xl bg-sky-500/10 border border-sky-500/30 text-xs text-sky-900 dark:text-sky-200 flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex items-start gap-2 min-w-0">
              <Clock className="w-4 h-4 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
              <div>
                <div className="font-semibold">
                  Otto L2 Auto Maintenance Queue ({deferredScheduledItems.length}{' '}
                  {deferredScheduledItems.length === 1 ? 'item' : 'items'} scheduled for{' '}
                  {formatMaintenanceWindow(guardrails)} local)
                </div>
                <p className="text-[11px] text-sky-800/90 dark:text-sky-200/90 mt-0.5">
                  Pushover alerts are suppressed while Otto owns these updates under{' '}
                  <code className="font-mono">L2_AUTO</code>. Otto will run them automatically during
                  the maintenance window, or click <strong>Let Otto Handle It</strong> to apply now.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Last Staging Result Feedback Banner */}
        {lastStagingResult && (
          <div
            className={`p-3 rounded-xl border text-xs flex flex-wrap items-center justify-between gap-2 ${
              lastStagingResult.status === 'VERIFIED_PROPOSAL_QUEUED'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-900 dark:text-emerald-200'
                : lastStagingResult.status === 'FAILED_HANDOFF_CREATED' || lastStagingResult.status === 'BLOCKED_POLICY'
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-900 dark:text-rose-200'
                : 'bg-amber-500/10 border-amber-500/30 text-amber-900 dark:text-amber-200'
            }`}
          >
            <span className="font-medium">{lastStagingResult.summary}</span>
            <div className="flex items-center gap-2">
              {lastStagingResult.traceRunId && (
                <button
                  type="button"
                  onClick={() => onInspectTrace(lastStagingResult.traceRunId)}
                  className="btn-secondary text-[11px] px-2.5 py-1 whitespace-nowrap"
                >
                  Inspect Trace
                </button>
              )}
              {lastStagingResult.proposalId && (
                <button
                  type="button"
                  onClick={onOpenApprovalQueue}
                  className="btn-primary text-[11px] px-2.5 py-1 whitespace-nowrap"
                >
                  Open Approval Card
                </button>
              )}
            </div>
          </div>
        )}

        {/* Filters Row (Zero native <select>!) */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 pt-2 border-t border-slate-100 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'actionable', label: `High-Impact Actionable (${openActionable.length})` },
                { id: 'patches', label: `Optional Direct Patches (${openPatches.length})` },
                { id: 'optional', label: `Optional Minor / Major (${openOptional.length})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                data-testid={`radar-tab-${tab.id}`}
                onClick={() => {
                  setViewTab(tab.id);
                  setAssetFilter('ALL');
                }}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  viewTab === tab.id
                    ? 'bg-[var(--color-brand-subtle)] text-[var(--color-brand-text)] border border-[var(--color-brand-ring)] font-semibold'
                    : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
            <div className="w-56">
              <CustomSelect
                value={assetFilter}
                onChange={setAssetFilter}
                options={assetOptions}
                placeholder="Filter Asset"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Results Matrix */}
      {loading && items.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-8 text-center text-xs text-slate-500">
          <Loader2 className="w-5 h-5 animate-spin mx-auto mb-2 text-[var(--color-brand-text)]" />
          Loading Upgrade Radar telemetry...
        </div>
      ) : groupedByAsset.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-8 text-center space-y-2">
          <CheckCircle2 className="w-7 h-7 mx-auto text-emerald-600 dark:text-emerald-400" />
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {items.length === 0
              ? 'No Upgrade Radar Scan Recorded Yet'
              : viewTab === 'actionable'
              ? 'All High-Impact Security & Infrastructure Clean'
              : 'No matching findings for current filter'}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
            {items.length === 0
              ? 'Click "Run Radar Scan" to inspect production CVEs, WSH APT/DietPi OS updates, cloudflared, SSL certificates, and Sync-SuitePackages drift.'
              : viewTab === 'actionable'
              ? 'Zero open direct production CVEs, WSH host updates, SSL expirations, or suite sync drift.'
              : 'All items in this view are clean or already addressed.'}
          </p>
          {summary?.lastScannedAt && (
            <div className="text-[11px] font-mono text-slate-400">
              Last scan: {formatRelativeTime(summary.lastScannedAt)}
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {groupedByAsset.map(([slug, group]) => (
            <div
              key={slug}
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden shadow-sm"
            >
              <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                    {group.assetName}
                  </span>
                  <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                    {slug}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500">
                    {group.hostingTarget}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {slug === 'wsh' && wshUpgradeProposal ? (
                    <>
                      {onCueProposal && (
                        <button
                          type="button"
                          data-testid="radar-cue-wsh-proposal-btn"
                          disabled={killSwitchActive}
                          onClick={() => onCueProposal(wshUpgradeProposal)}
                          className="btn-primary text-[11px] px-2.5 py-1 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                          title="Cue Otto to execute this WSH DietPi / APT upgrade now (simulating autonomous mode under L3 confirmation)"
                        >
                          <OttoIcon className="w-3 h-3" state="IDLE" />
                          <span>Let Otto Handle It</span>
                        </button>
                      )}
                      <button
                        type="button"
                        data-testid="radar-wsh-proposal-cta"
                        onClick={onOpenApprovalQueue}
                        className={`${
                          !onCueProposal && wshUpgradeProposal.status === 'PENDING_APPROVAL'
                            ? 'btn-primary'
                            : 'btn-tonal'
                        } text-[11px] px-2.5 py-1 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0`}
                      >
                        <Sparkles className="w-3 h-3" />
                        <span>
                          {wshUpgradeProposal.status === 'PENDING_APPROVAL'
                            ? 'Otto Approval Waiting →'
                            : 'Otto Shadow Logged →'}
                        </span>
                      </button>
                    </>
                  ) : slug === 'wsh' &&
                    onQueueWshUpgrade &&
                    group.rows.some((r) =>
                      ['WSH_APT_SECURITY', 'WSH_APT_STANDARD', 'WSH_DIETPI_OS', 'WSH_REBOOT_REQUIRED'].includes(
                        r.category
                      )
                    ) ? (
                    <button
                      type="button"
                      data-testid="radar-queue-wsh-upgrade-btn"
                      disabled={killSwitchActive}
                      onClick={onQueueWshUpgrade}
                      className="btn-primary text-[11px] px-2.5 py-1 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                      title={
                        killSwitchActive
                          ? 'Global Kill-Switch is active'
                          : 'Stage an L3 WSH DietPi / APT upgrade proposal in Otto Approval Queue'
                      }
                    >
                      <Sparkles className="w-3 h-3" />
                      <span>Queue L3 WSH Upgrade</span>
                    </button>
                  ) : null}
                  <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                    {group.rows.length} finding{group.rows.length === 1 ? '' : 's'}
                  </span>
                </div>
              </div>

              <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {group.rows.map((item) => {
                  const isStagingThis = stagingItemId === item.id;
                  const isCueingThis = cueingRadarItemId === item.id;
                  const cueAction = getOttoRadarCueAction(item, proposals);
                  const scheduleInfo = scheduleByItemId.get(item.id);
                  const stageDisabled =
                    killSwitchActive ||
                    Boolean(stagingItemId) ||
                    (verdict !== undefined && !verdict.allowed);

                  return (
                    <div
                      key={item.id}
                      data-testid={`radar-item-${item.id}`}
                      className="p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                    >
                      <div className="space-y-1 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-bold text-slate-900 dark:text-slate-100">
                            {item.packageName}
                          </span>
                          {(item.currentVersion || item.targetVersion) && (
                            <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 tabular-nums">
                              {item.currentVersion ?? '?'} &rarr; {item.targetVersion ?? 'latest'}
                            </span>
                          )}
                          <StatusBadge label={item.severity} variant={severityVariant(item.severity)} />
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300">
                            {CATEGORY_LABELS[item.category] ?? item.category}
                          </span>

                          {(() => {
                            const ownership = parseItemOwnership(item);
                            if (ownership === 'direct_prod') {
                              return (
                                <span
                                  data-testid={`ownership-badge-${item.id}`}
                                  className="text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/35"
                                  title="Directly declared in package.json dependencies (ships in production)"
                                >
                                  Direct (Prod)
                                </span>
                              );
                            }
                            if (ownership === 'direct_dev') {
                              return (
                                <span
                                  data-testid={`ownership-badge-${item.id}`}
                                  className="text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700"
                                  title="Directly declared in package.json devDependencies (build/test tooling only)"
                                >
                                  Direct (Dev)
                                </span>
                              );
                            }
                            if (ownership === 'transitive_upstream') {
                              return (
                                <span
                                  data-testid={`ownership-badge-${item.id}`}
                                  className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-500/35"
                                  title="Third-party transitive dependency not directly in package.json — Report-Only"
                                >
                                  <Lock className="w-2.5 h-2.5" />
                                  Upstream Library (Report-Only)
                                </span>
                              );
                            }
                            return null;
                          })()}

                          {item.status === 'STAGED' ? (
                            <span className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/35">
                              <CheckCircle2 className="w-3 h-3" />
                              -VerifyLocal Proof Ready
                            </span>
                          ) : !item.stageable && (item.semverChange === 'MINOR' || item.semverChange === 'MAJOR') ? (
                            <span
                              data-testid={`report-only-badge-${item.id}`}
                              className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700"
                              title="SemVer Major/Minor Lock: Report-Only until developer approves"
                            >
                              <Lock className="w-2.5 h-2.5" />
                              Report-Only ({item.semverChange})
                            </span>
                          ) : null}

                          {item.status === 'SNOOZED' && item.snoozedUntil && (
                            <span className="text-[10px] font-mono text-amber-700 dark:text-amber-300">
                              Snoozed until {item.snoozedUntil.slice(0, 10)}
                            </span>
                          )}

                          {scheduleInfo && (
                            <span
                              data-testid={`otto-scheduled-badge-${item.id}`}
                              title={scheduleInfo.note}
                              className="inline-flex items-center"
                            >
                              <StatusBadge
                                label={scheduleInfo.badgeLabel}
                                variant={scheduleInfo.state === 'deferred_window' ? 'info' : 'success'}
                              />
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-400">
                          {item.advisorySummary}
                        </p>
                        {scheduleInfo && (
                          <p className="text-[11px] text-sky-700 dark:text-sky-300">
                            {scheduleInfo.note}
                          </p>
                        )}
                      </div>

                      <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 shrink-0">
                        {cueAction && onCueRadarItem && (
                          <button
                            type="button"
                            onClick={() => onCueRadarItem(item)}
                            disabled={killSwitchActive || Boolean(cueingRadarItemId)}
                            className="btn-primary text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                            data-testid={`radar-cue-otto-btn-${item.id}`}
                            title={
                              killSwitchActive
                                ? 'Global Kill-Switch is active'
                                : `Cue Otto to handle ${item.packageName} via compiled action '${cueAction.actionId}' (autonomous simulation with confirmation & Tier A verification)`
                            }
                          >
                            {isCueingThis ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin" />
                            ) : (
                              <OttoIcon className="w-3.5 h-3.5" state="IDLE" />
                            )}
                            <span>{isCueingThis ? 'Running Otto...' : cueAction.label}</span>
                          </button>
                        )}

                        {item.stageable && item.status !== 'STAGED' && (
                          <button
                            type="button"
                            onClick={() => onStageItem(item)}
                            disabled={stageDisabled}
                            className="btn-primary text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                            data-testid={`stage-worktree-btn-${item.id}`}
                            title={
                              killSwitchActive
                                ? 'Global Kill-Switch is active'
                                : verdict && !verdict.allowed
                                ? verdict.deferReasons.join(' ')
                                : 'Stage & verify in isolated %LOCALAPPDATA% Git worktree (zero live repo edits)'
                            }
                          >
                            {isStagingThis ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin" />
                            ) : (
                              <GitBranch className="w-3.5 h-3.5" />
                            )}
                            <span>{isStagingThis ? 'Staging Worktree...' : 'Stage in Worktree Now'}</span>
                          </button>
                        )}

                        {!item.stageable &&
                          item.status === 'OPEN' &&
                          onSendRadarItemToMcp &&
                          isHighImpactActionableRadarItem(item) &&
                          (() => {
                            const queuedPkt = queuedHandoffs.find((h) => h.proposalId === item.id);
                            if (queuedPkt && onCopyHandoffCommand) {
                              const isCopied = copiedHandoffId === queuedPkt.id;
                              return (
                                <button
                                  type="button"
                                  data-testid={`radar-mcp-queued-${item.id}`}
                                  onClick={() => onCopyHandoffCommand(queuedPkt)}
                                  className="btn-tonal text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 border border-emerald-500/40 text-emerald-800 dark:text-emerald-300"
                                >
                                  {isCopied ? (
                                    <>
                                      <Check className="w-3.5 h-3.5" />
                                      <span>Copied /otto-handoff ✓</span>
                                    </>
                                  ) : (
                                    <>
                                      <Copy className="w-3.5 h-3.5" />
                                      <span>Queued in MCP · Copy Prompt</span>
                                    </>
                                  )}
                                </button>
                              );
                            }
                            return (
                              <button
                                type="button"
                                data-testid={`radar-send-mcp-btn-${item.id}`}
                                disabled={sendingRadarHandoffId === item.id}
                                onClick={() => onSendRadarItemToMcp(item)}
                                className={`${
                                  cueAction && onCueRadarItem ? 'btn-secondary' : 'btn-primary'
                                } text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0`}
                                title="Publish scrubbed upgrade context to Antigravity MCP and copy /otto-handoff prompt to handle this Major/infra upgrade directly"
                              >
                                <Send className="w-3.5 h-3.5" />
                                <span>
                                  {sendingRadarHandoffId === item.id
                                    ? 'Sending...'
                                    : 'Send to Antigravity MCP'}
                                </span>
                              </button>
                            );
                          })()}

                        {item.status === 'STAGED' && (
                          <button
                            type="button"
                            onClick={onOpenApprovalQueue}
                            className="btn-tonal text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                          >
                            <Sparkles className="w-3.5 h-3.5" />
                            <span>View L3 Approval</span>
                          </button>
                        )}

                        {item.status === 'SNOOZED' ? (
                          <button
                            type="button"
                            onClick={() => onSnoozeItem(item.id, 0)}
                            className="btn-secondary text-xs whitespace-nowrap flex-shrink-0"
                          >
                            Unsnooze
                          </button>
                        ) : (
                          <SnoozeSplitButton
                            onSnooze={(days) => onSnoozeItem(item.id, days)}
                            targetLabel={item.packageName}
                            defaultDays={30}
                          />
                        )}

                        <button
                          type="button"
                          onClick={() => onAskOtto(buildAskSeed(item))}
                          className="btn-secondary text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                          title="Investigate this upgrade item with Ask Otto"
                        >
                          <OttoIcon className="w-3.5 h-3.5" state="IDLE" />
                          <span>Ask Otto</span>
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Collapsible Zippy for Addressed / Staged / Snoozed / Resolved Items */}
      {filteredAddressed.length > 0 && (
        <div
          data-testid="radar-addressed-zippy"
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden shadow-sm"
        >
          <button
            type="button"
            data-testid="radar-addressed-zippy-toggle"
            onClick={() => setShowAddressedZippy((prev) => !prev)}
            className="w-full px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
              {showAddressedZippy ? (
                <ChevronDown className="w-4 h-4 text-slate-500" />
              ) : (
                <ChevronRight className="w-4 h-4 text-slate-500" />
              )}
              <span>Addressed &amp; Resolved ({filteredAddressed.length})</span>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 tabular-nums">
              {addressedCounts.staged > 0 && <span>{addressedCounts.staged} Staged</span>}
              {addressedCounts.snoozed > 0 && <span>{addressedCounts.snoozed} Snoozed</span>}
              {addressedCounts.resolved > 0 && <span>{addressedCounts.resolved} Resolved</span>}
            </div>
          </button>

          {showAddressedZippy && (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80 border-t border-slate-200 dark:border-slate-800">
              {filteredAddressed.map((item) => (
                <div
                  key={item.id}
                  data-testid={`addressed-radar-item-${item.id}`}
                  className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs bg-slate-50/70 dark:bg-slate-950/60"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
                    <StatusBadge
                      label={item.status}
                      variant={
                        item.status === 'RESOLVED' || item.status === 'STAGED'
                          ? 'success'
                          : 'warning'
                      }
                    />
                    <span className="font-mono font-bold text-slate-800 dark:text-slate-200">
                      {item.assetName}
                    </span>
                    <span className="font-mono text-slate-600 dark:text-slate-400">
                      {item.packageName}
                    </span>
                    {(item.currentVersion || item.targetVersion) && (
                      <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                        {item.currentVersion ?? '?'} &rarr; {item.targetVersion ?? 'latest'}
                      </span>
                    )}
                    {item.status === 'SNOOZED' && item.snoozedUntil && (
                      <span className="text-[10px] font-mono text-amber-700 dark:text-amber-300">
                        until {item.snoozedUntil.slice(0, 10)}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {item.status === 'STAGED' && (() => {
                      const stagedCue = getOttoRadarCueAction(item, proposals);
                      return (
                        <>
                          {stagedCue && onCueRadarItem && (
                            <button
                              type="button"
                              disabled={killSwitchActive || Boolean(cueingRadarItemId)}
                              onClick={() => onCueRadarItem(item)}
                              className="btn-primary text-[11px] px-2.5 py-1 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                              data-testid={`addressed-cue-otto-btn-${item.id}`}
                            >
                              <OttoIcon className="w-3 h-3" state="IDLE" />
                              <span>{stagedCue.label}</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={onOpenApprovalQueue}
                            className="btn-tonal text-[11px] px-2.5 py-1 whitespace-nowrap flex-shrink-0"
                          >
                            View L3 Approval
                          </button>
                        </>
                      );
                    })()}
                    {item.status === 'SNOOZED' && (
                      <button
                        type="button"
                        onClick={() => onSnoozeItem(item.id, 0)}
                        className="btn-secondary text-[11px] px-2.5 py-1 whitespace-nowrap"
                      >
                        Unsnooze
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {snapshot?.traceRunId && (
        <div className="flex items-center justify-end text-[11px] text-slate-500 gap-2">
          <ShieldAlert className="w-3.5 h-3.5" />
          <span>Every Upgrade Radar scan &amp; worktree verification persists a secret-scrubbed Trace Run.</span>
          <button
            type="button"
            onClick={() => onInspectTrace(snapshot.traceRunId!)}
            className="text-[var(--color-brand-text)] hover:underline font-mono"
          >
            Inspect Scan Trace
          </button>
        </div>
      )}
    </div>
  );
};
