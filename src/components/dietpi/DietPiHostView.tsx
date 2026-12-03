import { useMemo } from 'react';
import {
  WshSnapshot,
  TerminalTab,
  DiscoveredApp,
  FleetCronAuditSummary,
  OttoContextSeed,
  OttoProposalRow,
  SuricataGatekeeperStatusDto,
} from '../../lib/types';
import { OttoIcon } from '../agent/OttoAvatar';
import { RefreshCw, Server, Terminal, ShieldAlert, Cpu, Clock, Network, Sparkles, ArrowRight } from 'lucide-react';
import { SegmentedControl, StatusBadge } from '@lagosr/panorama-ui-kit';
import { buildRemoteSshCommand } from '../../lib/script-adapters';
import { auditFleetCrons, computeDietPiBadges, type DietPiTabBadge } from '../../lib/cron-auditor';
import { synthesizeTopology, computeTopologyBadges } from '../../lib/topology-synthesizer';
import { CronManagerPanel, type CronActionRequest } from './CronManagerPanel';
import { DietPiHardwareNetworkCard } from '../topology/DietPiHardwareNetworkCard';

export type DietPiSubTab = 'host' | 'interfaces' | 'crons';

interface DietPiHostViewProps {
  snapshot: WshSnapshot | null;
  apps?: DiscoveredApp[];
  cronSummary?: FleetCronAuditSummary;
  subTab?: DietPiSubTab;
  onSelectSubTab?: (tab: DietPiSubTab) => void;
  isLoading: boolean;
  isCronActionBusy?: boolean;
  terminalTabs?: TerminalTab[];
  onRefresh: () => void;
  onTriggerAction: (actionLabel: string, cmd: string, args: string[]) => void;
  onTriggerCronAction?: (req: CronActionRequest) => void;
  onTriggerReboot: () => void;
  onNavigateToTopology?: () => void;
  onNavigateToHardening?: () => void;
  onOpenInBottomConsole?: (tabId?: string) => void;
  onAbortJob?: (id: string) => void;
  onClearTab?: (id: string) => void;
  isRebooting?: boolean;
  suricataStatus?: SuricataGatekeeperStatusDto | null;
  wshUpgradeProposal?: OttoProposalRow | null;
  onQueueWshUpgradeInOtto?: () => void;
  onCueOttoProposal?: (proposal: OttoProposalRow) => void;
  onCueWshUpgradeInOtto?: () => void;
  onOpenOttoApprovals?: () => void;
  onAskOtto?: (seed: OttoContextSeed) => void;
}

function normalizeDietPiUpdateAvailable(raw?: string | null): string | null {
  const trimmed = (raw || '').trim();
  if (!trimmed) return null;
  const lower = trimmed.toLowerCase();
  if (['false', 'none', '0', 'n/a', 'unknown', 'up-to-date', 'up to date'].includes(lower)) {
    return null;
  }
  return trimmed;
}

export function DietPiHostView({
  snapshot,
  apps = [],
  cronSummary,
  subTab = 'host',
  onSelectSubTab,
  isLoading,
  isCronActionBusy = false,
  onRefresh,
  onTriggerAction,
  onTriggerCronAction,
  onTriggerReboot,
  onNavigateToTopology,
  onNavigateToHardening,
  isRebooting = false,
  suricataStatus = null,
  wshUpgradeProposal = null,
  onQueueWshUpgradeInOtto,
  onCueOttoProposal,
  onCueWshUpgradeInOtto,
  onOpenOttoApprovals,
  onAskOtto,
}: DietPiHostViewProps) {
  const effectiveCronSummary = cronSummary ?? auditFleetCrons(apps, snapshot);
  const dietpiBadges = computeDietPiBadges(snapshot, effectiveCronSummary);
  const topology = useMemo(
    () => synthesizeTopology(apps, snapshot, null),
    [apps, snapshot]
  );
  const topologyBadges = useMemo(
    () => computeTopologyBadges(topology, snapshot !== null),
    [topology, snapshot]
  );

  const renderTabBadge = (badge: DietPiTabBadge) => {
    if (badge.count <= 0) return undefined;
    return (
      <span
        className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono font-bold tabular-nums leading-none whitespace-nowrap flex-shrink-0 ${
          badge.severity === 'error'
            ? 'bg-rose-600 text-white shadow-[0_0_6px_rgba(244,63,94,0.45)] animate-pulse'
            : 'bg-amber-500/20 text-amber-800 dark:text-amber-300 border border-amber-500/40'
        }`}
      >
        {badge.count}
      </span>
    );
  };
  const formatUptime = (totalSeconds: number) => {
    const days = Math.floor(totalSeconds / 86400);
    const hours = Math.floor((totalSeconds % 86400) / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    return `${days}d ${hours}h ${minutes}m`;
  };

  const parseAptList = (raw: string) => {
    if (!raw) return [];
    return raw
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('Listing...'))
      .map((line) => {
        const parts = line.split(' ');
        const pkg = parts[0] || '';
        return {
          pkg,
          raw: line,
        };
      });
  };

  const upgradablePkgs = parseAptList(snapshot?.apt_upgradable_raw || '');
  const dietpiUpdateAvailable = normalizeDietPiUpdateAvailable(snapshot?.dietpi_update_available);

  return (
    <div className="p-6 w-full min-w-0 max-w-[1920px] mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2 tracking-tight">
            <Server className="w-5 h-5 text-[var(--color-brand-text)] shrink-0" />
            <span>DietPi Web Services Host (WSH)</span>
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            Raspberry Pi 5 OS health, APT packages, host NICs/sockets, scheduled crons, and maintenance actions
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {onNavigateToTopology && (
            <button
              type="button"
              onClick={onNavigateToTopology}
              className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
            >
              <Network className="w-3.5 h-3.5" />
              <span>Topology &amp; Ingress →</span>
            </button>
          )}
          <button
            onClick={onTriggerReboot}
            disabled={isRebooting}
            className="btn-danger text-xs py-1.5 px-3 whitespace-nowrap flex-shrink-0"
            title="Initiate graceful reboot of DietPi WSH and verify recovery"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRebooting ? 'animate-spin' : ''}`} />
            {isRebooting ? 'Rebooting...' : 'Reboot Host'}
          </button>

          <button
            onClick={onRefresh}
            disabled={isLoading}
            className="btn-secondary text-xs py-1.5 px-3 whitespace-nowrap flex-shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            Refresh Snapshot
          </button>
        </div>
      </div>

      {/* Reboot Banner if needed */}
      {(snapshot?.reboot_required || isRebooting) && (
        <div className="rounded-2xl border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 p-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400 flex-shrink-0 animate-pulse" />
            <div>
              <p className="text-sm font-semibold text-rose-900 dark:text-rose-200">
                {isRebooting ? 'Reboot In Progress' : 'Reboot Required'}
              </p>
              <p className="text-xs text-rose-800 dark:text-rose-300/80">
                {isRebooting
                  ? 'Host is restarting and verifying recovery of SSH, Lighttpd, Docker, and apps...'
                  : 'Kernel or system libraries have been upgraded (/var/run/reboot-required)'}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {onAskOtto && (
              <button
                type="button"
                onClick={() =>
                  onAskOtto({
                    kind: 'dietpi_host',
                    entityId: 'wsh-reboot-required',
                    originView: 'dietpi',
                    title: 'DietPi WSH Reboot Required',
                    severity: 'HIGH',
                    summary: `Kernel ${snapshot?.kernel || 'unknown'} flagged /var/run/reboot-required with ${upgradablePkgs.length} pending APT package(s).`,
                    metadata: {
                      kernel: snapshot?.kernel,
                      dietpiVersion: snapshot?.dietpi_version,
                      rebootRequired: snapshot?.reboot_required,
                      services: snapshot?.services,
                      upgradablePackagesCount: upgradablePkgs.length,
                    },
                    starterPrompts: [
                      'DietPi WSH has /var/run/reboot-required set. Assess the blast radius on PanoramaAuth, Lighttpd, cloudflared, and our 6 containers, and tell me the safest reboot checklist.',
                      'Should we verify any active crons or backups before rebooting WSH?',
                    ],
                  })
                }
                className="btn-secondary text-xs py-1.5 px-3 flex items-center gap-1.5 whitespace-nowrap"
              >
                <OttoIcon state="IDLE" className="w-3.5 h-3.5" />
                <span>Ask Otto</span>
              </button>
            )}
            <button
              onClick={onTriggerReboot}
              disabled={isRebooting}
              className="btn-danger text-xs py-1.5 px-3"
            >
              {isRebooting ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  Verifying Reboot...
                </>
              ) : (
                'Reboot WSH Now'
              )}
            </button>
          </div>
        </div>
      )}

      {/* Host Metrics & Hardware */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-slate-600 dark:text-slate-400">DietPi Version</p>
            {dietpiUpdateAvailable && (
              <span
                data-testid="dietpi-os-update-badge"
                className="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold tabular-nums bg-amber-500/20 text-amber-800 dark:text-amber-300 border border-amber-500/40 whitespace-nowrap"
              >
                Update: {dietpiUpdateAvailable}
              </span>
            )}
          </div>
          <p className="text-lg font-bold tabular-nums text-slate-900 dark:text-slate-100 mt-1 font-mono">
            {snapshot?.dietpi_version || 'Loading...'}
          </p>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 font-mono">Linux {snapshot?.kernel || 'kernel'}</p>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm">
          <p className="text-xs font-medium text-slate-600 dark:text-slate-400">Host Uptime</p>
          <p className="text-lg font-bold tabular-nums text-slate-900 dark:text-slate-100 mt-1 font-mono">
            {snapshot ? formatUptime(snapshot.uptime_secs) : 'Loading...'}
          </p>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">Host: {snapshot?.hostname || 'wsh'}</p>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm">
          <p className="text-xs font-medium text-slate-600 dark:text-slate-400">RPi 5 Thermal State</p>
          <div className="flex items-center gap-2 mt-1">
            <Cpu className="w-5 h-5 text-emerald-700 dark:text-emerald-400" />
            <span className="text-lg font-bold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
              {snapshot?.rpi_throttled === '0x0' ? 'Normal (0x0)' : snapshot?.rpi_throttled || 'OK'}
            </span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">vcgencmd get_throttled</p>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm">
          <p className="text-xs font-medium text-slate-600 dark:text-slate-400">System Services</p>
          <div className="mt-1 space-y-1 font-mono text-xs">
            <div className="flex justify-between">
              <span className="text-slate-600 dark:text-slate-400">Lighttpd:</span>
              <span className={snapshot?.services.lighttpd === 'active' ? 'text-emerald-700 dark:text-emerald-400 font-semibold' : 'text-slate-600 dark:text-slate-400'}>
                {snapshot?.services.lighttpd || 'Checking'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-600 dark:text-slate-400">Docker:</span>
              <span className={snapshot?.services.docker === 'active' ? 'text-emerald-700 dark:text-emerald-400 font-semibold' : 'text-slate-600 dark:text-slate-400'}>
                {snapshot?.services.docker || 'Checking'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-600 dark:text-slate-400">Cron:</span>
              <span className={snapshot?.services.cron === 'active' ? 'text-emerald-700 dark:text-emerald-400 font-semibold' : 'text-rose-700 dark:text-rose-400 font-semibold'}>
                {snapshot?.services.cron || 'Checking'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Sub-view Switcher: Host & APT | Host Interfaces & Sockets | Scheduled Crons & Heartbeats */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedControl<DietPiSubTab>
          value={subTab}
          onChange={(val) => onSelectSubTab?.(val)}
          size="md"
          options={[
            {
              value: 'host',
              label: 'Host & APT Packages',
              icon: <Server className="w-3.5 h-3.5" />,
              badge: renderTabBadge(dietpiBadges.tabs.host),
            },
            {
              value: 'interfaces',
              label: 'Host Interfaces & Sockets',
              icon: <Network className="w-3.5 h-3.5" />,
              badge: renderTabBadge(topologyBadges.tabs.hardware),
            },
            {
              value: 'crons',
              label: 'Scheduled Crons & Heartbeats',
              icon: <Clock className="w-3.5 h-3.5" />,
              badge: renderTabBadge(dietpiBadges.tabs.crons),
            },
          ]}
        />
      </div>

      {subTab === 'crons' ? (
        <CronManagerPanel
          summary={effectiveCronSummary}
          hasSnapshot={snapshot !== null}
          isBusy={isCronActionBusy}
          onTriggerCronAction={(req) => onTriggerCronAction?.(req)}
        />
      ) : subTab === 'interfaces' ? (
        <DietPiHardwareNetworkCard
          topology={topology}
          suricataStatus={suricataStatus}
          onRefresh={onRefresh}
          onNavigateToHardening={onNavigateToHardening}
        />
      ) : (
        /* Upgradable APT Packages */
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h3 className="font-semibold text-slate-900 dark:text-slate-100 text-sm flex items-center gap-2 tabular-nums">
              <Terminal className="w-4 h-4 text-[var(--color-brand-text)]" />
              Upgradable Debian APT Packages ({upgradablePkgs.length})
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Cached from apt list --upgradable via stateless read-only snapshot
            </p>
          </div>

          <div className="flex items-center gap-2">
            {onAskOtto && (
              <button
                type="button"
                data-testid="dietpi-apt-ask-otto-btn"
                onClick={() =>
                  onAskOtto({
                    kind: 'dietpi_host',
                    entityId: 'wsh-apt-packages',
                    originView: 'dietpi',
                    title: `DietPi WSH Host & APT Audit (${upgradablePkgs.length} upgradable)`,
                    severity: upgradablePkgs.length > 0 ? 'MEDIUM' : 'LOW',
                    summary: `${upgradablePkgs.length} upgradable APT package(s), rebootRequired=${Boolean(snapshot?.reboot_required)}, cronAlerts=${dietpiBadges.tabs.crons.count}`,
                    metadata: {
                      kernel: snapshot?.kernel,
                      dietpiVersion: snapshot?.dietpi_version,
                      rebootRequired: snapshot?.reboot_required,
                      upgradablePackages: upgradablePkgs.slice(0, 40),
                      services: snapshot?.services,
                      cronAlertsCount: dietpiBadges.tabs.crons.count,
                    },
                    starterPrompts: [
                      `Review the ${upgradablePkgs.length} pending Debian APT upgrade(s) on DietPi WSH. Identify any high-risk packages (kernel, docker, lighttpd, openssh, libc) that require a reboot or extra caution before upgrading.`,
                      'Are any of these APT packages security fixes that should be prioritized?',
                    ],
                  })
                }
                className="btn-secondary text-xs py-1.5 px-3 flex items-center gap-1.5 whitespace-nowrap"
              >
                <OttoIcon state="IDLE" className="w-3.5 h-3.5" />
                <span>Ask Otto</span>
              </button>
            )}
            <button
              onClick={() => {
                const sshCmd = buildRemoteSshCommand(
                  'DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y'
                );
                onTriggerAction('Upgrade APT Packages', sshCmd.command, sshCmd.args);
              }}
              className="btn-primary text-xs py-1.5 px-3"
            >
              Upgrade All Packages
            </button>
          </div>
        </div>

        {/* Otto WSH Upgrade Engagement & Burn-In Status Strip */}
        {(wshUpgradeProposal || upgradablePkgs.length > 0 || dietpiUpdateAvailable) && (
          <div
            data-testid="dietpi-otto-upgrade-strip"
            className={`rounded-xl border p-3.5 flex flex-wrap items-center justify-between gap-3 ${
              wshUpgradeProposal?.status === 'PENDING_APPROVAL'
                ? 'bg-amber-50 dark:bg-amber-500/10 border-amber-300 dark:border-amber-500/35'
                : wshUpgradeProposal?.status === 'SHADOW_LOGGED'
                ? 'bg-sky-50 dark:bg-sky-500/10 border-sky-300 dark:border-sky-500/35'
                : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800'
            }`}
          >
            <div className="flex items-start gap-2.5 min-w-0 flex-1">
              <OttoIcon
                state={wshUpgradeProposal ? 'AWAITING_APPROVAL' : 'IDLE'}
                className="w-5 h-5 shrink-0 mt-0.5"
              />
              <div className="min-w-0 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    label={
                      wshUpgradeProposal?.status === 'PENDING_APPROVAL'
                        ? 'Otto Waiting for L3 Approval'
                        : wshUpgradeProposal?.status === 'SHADOW_LOGGED'
                        ? 'Otto Burn-In Shadow Logged'
                        : 'Otto Ready to Stage Upgrade'
                    }
                    variant={
                      wshUpgradeProposal?.status === 'PENDING_APPROVAL'
                        ? 'warning'
                        : wshUpgradeProposal?.status === 'SHADOW_LOGGED'
                        ? 'info'
                        : 'neutral'
                    }
                  />
                  {dietpiUpdateAvailable && (
                    <span className="text-[11px] font-mono text-amber-800 dark:text-amber-300 font-semibold">
                      DietPi OS {snapshot?.dietpi_version || '?'} &rarr; {dietpiUpdateAvailable}
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-700 dark:text-slate-300">
                  {wshUpgradeProposal
                    ? `${wshUpgradeProposal.title} — ${wshUpgradeProposal.rcaSummary}`
                    : `Otto automatically tracks WSH APT & DietPi OS updates during background Burn-In sweeps (zero extra SSH SYNs). Stage a policy-checked L3 approval card to inspect package risk and run with post-upgrade health checks.`}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {wshUpgradeProposal && onCueOttoProposal && (
                <button
                  type="button"
                  data-testid="dietpi-cue-otto-wsh-btn"
                  onClick={() => onCueOttoProposal(wshUpgradeProposal)}
                  className="btn-primary text-xs py-1.5 px-3 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                  title="Cue Otto to execute the WSH DietPi / APT upgrade now (simulating autonomous mode)"
                >
                  <OttoIcon className="w-3.5 h-3.5" state="IDLE" />
                  <span>Let Otto Handle It</span>
                </button>
              )}
              {!wshUpgradeProposal && onCueWshUpgradeInOtto && (
                <button
                  type="button"
                  data-testid="dietpi-cue-otto-wsh-btn"
                  onClick={onCueWshUpgradeInOtto}
                  className="btn-primary text-xs py-1.5 px-3 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                  title="Stage & execute the WSH DietPi / APT upgrade via Otto now (simulating autonomous mode)"
                >
                  <OttoIcon className="w-3.5 h-3.5" state="IDLE" />
                  <span>Let Otto Handle It</span>
                </button>
              )}
              {wshUpgradeProposal && onOpenOttoApprovals ? (
                <button
                  type="button"
                  data-testid="dietpi-review-in-otto-btn"
                  onClick={onOpenOttoApprovals}
                  className={`${
                    onCueOttoProposal ? 'btn-secondary' : 'btn-primary'
                  } text-xs py-1.5 px-3 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0`}
                >
                  <span>Review in Otto</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              ) : onQueueWshUpgradeInOtto ? (
                <button
                  type="button"
                  data-testid="dietpi-stage-otto-wsh-btn"
                  onClick={onQueueWshUpgradeInOtto}
                  className="btn-tonal text-xs py-1.5 px-3 inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Stage in Otto (L3)</span>
                </button>
              ) : null}
            </div>
          </div>
        )}

        {upgradablePkgs.length === 0 ? (
          <div className="text-center py-6 text-xs text-slate-600 dark:text-slate-400 font-mono">
            All system packages are fully up-to-date.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-100 dark:border-slate-800 text-slate-600 dark:text-slate-400">
                  <th className="pb-2">Package Name</th>
                  <th className="pb-2">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {upgradablePkgs.map((pkg, idx) => (
                  <tr key={idx} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2 text-emerald-700 dark:text-emerald-400 font-semibold">{pkg.pkg}</td>
                    <td className="py-2 text-slate-600 dark:text-slate-400 truncate max-w-xl">{pkg.raw}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      )}
    </div>
  );
}
