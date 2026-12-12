import React, { useMemo, useState } from 'react';
import { StatusBadge, ToggleSwitch } from '@lagosr/panorama-ui-kit';
import {
  Activity,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  Filter,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { CustomSelect } from '../ui/CustomSelect';
import { formatLocalDateTime, formatRelativeTime } from '../../lib/formatters';
import type {
  OttoAutonomousActionItem,
  OttoAutonomousOverviewDto,
  OttoContextSeed,
} from '../../lib/types';

interface OttoSelfHealsPanelProps {
  overview: OttoAutonomousOverviewDto | null;
  isLoading?: boolean;
  onRefresh: () => Promise<void>;
  onInspectTrace: (traceRunId: string) => void;
  onAskOtto?: (seed: OttoContextSeed) => void;
}

const PRE_ELEVATION_FLOW_IDS = new Set([
  'triage_unifi_ghost_mac',
  'triage_appliance_reprobe',
  'triage_app_health_reprobe',
  'triage_backup_grace',
  'triage_collector_retry',
]);

const CATEGORY_OPTIONS = [
  { value: 'ALL', label: 'All Autonomous Actions' },
  { value: 'PRE_ELEVATION_TRIAGE', label: 'Pre-Elevation Triage' },
  { value: 'L2_SELF_HEAL', label: 'L2 Self-Heals' },
  { value: 'SOAK_GUARD', label: 'Soak Guards' },
  { value: 'WAF_AUTO_DEFENSE', label: 'WAF Auto-Defense' },
];

export interface FormattedAutonomousReason {
  summary: string;
  rawDetails: string | null;
}

/**
 * Formats structured JSON audit payloads (such as WSH APT `ACTION_EXECUTION` receipts)
 * into a concise human-readable summary while preserving expandable raw details.
 */
export function formatAutonomousReason(reason: string): FormattedAutonomousReason {
  const trimmed = (reason || '').trim();
  if (!trimmed) {
    return { summary: 'Completed with no additional detail.', rawDetails: null };
  }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        exitCode?: number;
        verified?: boolean;
        rebootRequired?: boolean;
        outputTail?: unknown;
        detail?: string;
        summary?: string;
      };
      const parts: string[] = [];
      if (typeof parsed.exitCode === 'number') {
        parts.push(`Exit ${parsed.exitCode}`);
      }
      if (typeof parsed.verified === 'boolean') {
        parts.push(parsed.verified ? 'Verified' : 'Unverified');
      }
      if (typeof parsed.rebootRequired === 'boolean') {
        parts.push(parsed.rebootRequired ? 'Reboot required' : 'No reboot required');
      }
      if (typeof parsed.summary === 'string' && parsed.summary.trim()) {
        parts.push(parsed.summary.trim());
      } else if (typeof parsed.detail === 'string' && parsed.detail.trim()) {
        parts.push(parsed.detail.trim());
      }
      const tailLines = Array.isArray(parsed.outputTail)
        ? parsed.outputTail.filter((v): v is string => typeof v === 'string')
        : [];
      const summary =
        parts.length > 0 ? parts.join(' · ') : 'Structured execution telemetry recorded';
      const rawDetails =
        tailLines.length > 0
          ? tailLines.join('\n')
          : JSON.stringify(parsed, null, 2);
      return { summary, rawDetails };
    } catch {
      return { summary: trimmed, rawDetails: null };
    }
  }
  return { summary: trimmed, rawDetails: null };
}

export function filterAutonomousActions(
  items: OttoAutonomousActionItem[],
  filters: {
    category: string;
    search: string;
    onlyPrevented: boolean;
  }
): OttoAutonomousActionItem[] {
  const q = filters.search.trim().toLowerCase();
  return items.filter((item) => {
    if (filters.category !== 'ALL' && item.category !== filters.category) {
      return false;
    }
    if (filters.onlyPrevented && !item.preventedAlert) {
      return false;
    }
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      item.decision.toLowerCase().includes(q) ||
      item.reason.toLowerCase().includes(q) ||
      (item.assetSlug || '').toLowerCase().includes(q) ||
      (item.actionId || '').toLowerCase().includes(q)
    );
  });
}

function decisionBadgeVariant(
  item: OttoAutonomousActionItem
): 'success' | 'info' | 'warning' | 'danger' | 'neutral' {
  if (item.preventedAlert || item.decision === 'HEALTHY_VERIFIED' || item.decision === 'EXECUTED_L2') {
    return 'success';
  }
  if (item.decision === 'PROMOTED_CONFIRMED') {
    return 'warning';
  }
  if (item.decision === 'FAILED' || item.decision === 'ROLLED_BACK') {
    return 'danger';
  }
  if (item.decision === 'EXPIRED_REVERTED') {
    return 'info';
  }
  return 'neutral';
}

function decisionBadgeLabel(item: OttoAutonomousActionItem): string {
  switch (item.decision) {
    case 'SUPPRESSED_BENIGN':
      return 'Prevented Alert';
    case 'RECOVERED_ON_RETRY':
      return 'Recovered on Retry';
    case 'PROMOTED_CONFIRMED':
      return 'Confirmed Escalation';
    case 'EXECUTED_L2':
      return 'L2 Auto Executed';
    case 'HEALTHY_VERIFIED':
      return 'Soak Verified';
    case 'EXPIRED_REVERTED':
      return 'WAF Auto-Reverted';
    case 'ROLLED_BACK':
      return 'Auto-Rolled Back';
    case 'FAILED':
      return 'Failed';
    default:
      return item.decision;
  }
}

function categoryBadgeLabel(category: string): string {
  switch (category) {
    case 'PRE_ELEVATION_TRIAGE':
      return 'Pre-Elevation Triage';
    case 'L2_SELF_HEAL':
      return 'L2 Self-Heal';
    case 'SOAK_GUARD':
      return 'Soak Guard';
    case 'WAF_AUTO_DEFENSE':
      return 'WAF Auto-Defense';
    default:
      return category;
  }
}

export const OttoSelfHealsPanel: React.FC<OttoSelfHealsPanelProps> = ({
  overview,
  isLoading = false,
  onRefresh,
  onInspectTrace,
  onAskOtto,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [onlyPrevented, setOnlyPrevented] = useState<boolean>(false);
  const [expandedDetailIds, setExpandedDetailIds] = useState<Record<string, boolean>>({});

  const summary = overview?.summary ?? {
    totalAutonomousCount: 0,
    suppressedAlertsCount: 0,
    suppressedAlerts24h: 0,
    suppressedAlerts7d: 0,
    l2SelfHealsCount: 0,
    soaksVerifiedCount: 0,
    collectorRecoveriesCount: 0,
    promotedConfirmedCount: 0,
  };

  const triageFlows = useMemo(() => {
    const flows = overview?.byFlowCounts ?? [];
    return flows.filter((f) => PRE_ELEVATION_FLOW_IDS.has(f.flowId));
  }, [overview?.byFlowCounts]);

  const filteredItems = useMemo(() => {
    return filterAutonomousActions(overview?.items ?? [], {
      category: categoryFilter,
      search: searchQuery,
      onlyPrevented,
    });
  }, [overview?.items, categoryFilter, searchQuery, onlyPrevented]);

  const toggleDetails = (id: string) => {
    setExpandedDetailIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[var(--color-brand-text)]" />
              <span>Autonomous Self-Heals &amp; Pre-Elevation Triage</span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Every autonomous L2 remediation, post-deploy soak verification, WAF TTL auto-revert, and pre-elevation first-pass check Otto ran before waking you on Pushover.
            </p>
          </div>
          <button
            type="button"
            disabled={isLoading}
            onClick={() => void onRefresh()}
            className="btn-secondary text-xs px-3 py-2 min-h-[40px] flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            <span>{isLoading ? 'Refreshing...' : 'Refresh Ledger'}</span>
          </button>
        </div>

        {/* 4-Card KPI Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 mt-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>Alerts Prevented</span>
              <Sparkles className="w-3.5 h-3.5 text-emerald-500" />
            </div>
            <div className="mt-1 text-2xl font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
              {summary.suppressedAlertsCount}
            </div>
            <div className="mt-0.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              24h: {summary.suppressedAlerts24h} · 7d: {summary.suppressedAlerts7d}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>L2 Self-Heals</span>
              <Wrench className="w-3.5 h-3.5 text-[var(--color-brand-text)]" />
            </div>
            <div className="mt-1 text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {summary.l2SelfHealsCount}
            </div>
            <div className="mt-0.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Autonomous L2 executions
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>Soaks Verified</span>
              <CheckCircle2 className="w-3.5 h-3.5 text-sky-500" />
            </div>
            <div className="mt-1 text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {summary.soaksVerifiedCount}
            </div>
            <div className="mt-0.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Collector retries: {summary.collectorRecoveriesCount}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>Confirmed Escalations</span>
              <ShieldAlert className="w-3.5 h-3.5 text-amber-500" />
            </div>
            <div className="mt-1 text-2xl font-bold tabular-nums text-amber-700 dark:text-amber-400">
              {summary.promotedConfirmedCount}
            </div>
            <div className="mt-0.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Verified persistent after re-check
            </div>
          </div>
        </div>
      </div>

      {/* 5-Flow Pre-Elevation First-Pass Triage Coverage */}
      {triageFlows.length > 0 && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5" />
              <span>Pre-Elevation First-Pass Verification Gates</span>
            </h3>
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Active on Pushover &amp; 360° Threat Audit
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
            {triageFlows.map((flow) => (
              <div
                key={flow.flowId}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3 py-2.5 flex flex-col justify-between gap-1"
              >
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 truncate">
                  {flow.label}
                </span>
                <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                  <span className="text-emerald-700 dark:text-emerald-400 font-semibold">
                    {flow.preventedCount} prevented
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {flow.escalatedCount} confirmed
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Filter Bar & Autonomous Timeline */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-600 dark:text-slate-300">
              <Filter className="w-3.5 h-3.5" />
              <span>Filter:</span>
            </div>
            <div className="min-w-[200px]">
              <CustomSelect
                value={categoryFilter}
                onChange={setCategoryFilter}
                options={CATEGORY_OPTIONS}
              />
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search MAC, app, decision..."
                className="pl-8 pr-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-[var(--color-brand-ring)] min-h-[40px] w-56"
              />
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
              Prevented Alerts Only
            </span>
            <ToggleSwitch
              checked={onlyPrevented}
              onChange={setOnlyPrevented}
              label="Prevented Alerts Only"
            />
          </div>
        </div>

        {filteredItems.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-8 text-center space-y-2">
            <ShieldCheck className="w-8 h-8 text-slate-400 mx-auto" />
            <p className="text-sm font-semibold text-slate-700 dark:text-slate-300">
              {overview && overview.items.length > 0
                ? 'No autonomous actions match the current filters'
                : 'No autonomous self-heal or pre-elevation triage events recorded yet'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              As Otto verifies transient ghost MACs, re-probes blips before Pushover, retries transient collectors, or executes L2 heals, every action will be audited here.
            </p>
          </div>
        ) : (
          <div className="space-y-2.5">
            {filteredItems.map((item) => {
              const formatted = formatAutonomousReason(item.reason);
              const isExpanded = Boolean(expandedDetailIds[item.id]);
              return (
                <div
                  key={item.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5 space-y-2"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge
                          label={decisionBadgeLabel(item)}
                          variant={decisionBadgeVariant(item)}
                        />
                        <StatusBadge
                          label={categoryBadgeLabel(item.category)}
                          variant="neutral"
                        />
                        {item.assetSlug && (
                          <span className="px-2 py-0.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                            {item.assetSlug}
                          </span>
                        )}
                      </div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {item.title}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 break-words">
                        {formatted.summary}
                      </p>
                    </div>

                    <div className="flex flex-col items-end gap-2 flex-shrink-0">
                      <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 text-right">
                        <div>{formatRelativeTime(item.createdAt)}</div>
                        <div>{formatLocalDateTime(item.createdAt)}</div>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {formatted.rawDetails && (
                          <button
                            type="button"
                            onClick={() => toggleDetails(item.id)}
                            className="btn-ghost text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap"
                          >
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" />
                            )}
                            <span>Details</span>
                          </button>
                        )}
                        {item.traceRunId && (
                          <button
                            type="button"
                            onClick={() => onInspectTrace(item.traceRunId!)}
                            className="btn-secondary text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>Inspect Trace</span>
                          </button>
                        )}
                        {onAskOtto && (
                          <button
                            type="button"
                            onClick={() =>
                              onAskOtto({
                                kind: 'general',
                                originView: 'agent',
                                entityId: item.id,
                                title: item.title,
                                severity:
                                  item.decision === 'PROMOTED_CONFIRMED'
                                    ? 'HIGH'
                                    : item.decision === 'FAILED'
                                    ? 'MEDIUM'
                                    : 'LOW',
                                summary: formatted.summary,
                                metadata: {
                                  category: item.category,
                                  eventType: item.eventType,
                                  actionId: item.actionId ?? null,
                                  assetSlug: item.assetSlug ?? null,
                                  decision: item.decision,
                                  preventedAlert: item.preventedAlert,
                                },
                                starterPrompts: [
                                  `Review this Otto autonomous action (${item.decision}) for ${item.assetSlug || 'system'}: "${formatted.summary}". Confirm whether the decision was appropriate and if any threshold should be tuned.`,
                                ],
                              })
                            }
                            className="btn-ghost text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap"
                          >
                            <Sparkles className="w-3.5 h-3.5" />
                            <span>Ask Otto</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>

                  {formatted.rawDetails && isExpanded && (
                    <pre className="mt-2 p-3 rounded-lg bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto whitespace-pre-wrap">
                      {formatted.rawDetails}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
