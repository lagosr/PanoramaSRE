import React, { useMemo, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { SegmentedControl, StatusBadge, ToggleSwitch } from '@lagosr/panorama-ui-kit';
import {
  Activity,
  BrainCircuit,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Database,
  Eye,
  FileCode2,
  Filter,
  Globe,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import { CustomSelect } from '../ui/CustomSelect';
import { OttoMarkdownRenderer } from './OttoMarkdownRenderer';
import {
  evidenceToneClass,
  normalizeTraceStepPresentation,
  parseTraceStepEvidence,
} from './OttoTraceInspectorDrawer';
import { formatLocalDateTime, formatRelativeTime } from '../../lib/formatters';
import type {
  OttoAutonomousActionItem,
  OttoAutonomousOverviewDto,
  OttoAutonomousReasoningStep,
  OttoContextSeed,
  OttoReasoningEvidenceKv,
  OttoTraceDetailDto,
} from '../../lib/types';

export type ReasoningVerbosity = 'compact' | 'detailed' | 'verbose';
export type AutonomousScopeFilter = 'all' | 'changes' | 'prevented' | 'issues';
export type ImpactDomain = 'DATA' | 'SYSTEM' | 'SITE' | 'NONE';
export type ImpactDomainFilter = 'ALL' | 'SITE' | 'SYSTEM' | 'DATA';

interface OttoSelfHealsPanelProps {
  overview: OttoAutonomousOverviewDto | null;
  isLoading?: boolean;
  initialExpandedIds?: string[];
  initialVerbosity?: ReasoningVerbosity;
  initialDeepDiveItemId?: string | null;
  initialScope?: AutonomousScopeFilter;
  initialImpactDomain?: ImpactDomainFilter;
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
  'triage_smoke_recheck',
  'triage_otto_owned',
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

export function formatExecutionDuration(ms?: number | null): string | null {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return null;
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const mins = Math.floor(secs / 60);
  const remSecs = secs - mins * 60;
  return `${mins}m ${remSecs.toFixed(1)}s`;
}

export function classifyAutonomousImpact(item: OttoAutonomousActionItem): {
  mutatedState: boolean;
  impactDomain: ImpactDomain;
} {
  if (typeof item.mutatedState === 'boolean' && item.impactDomain) {
    const norm = item.impactDomain.trim().toUpperCase();
    const domain: ImpactDomain =
      norm === 'DATA' || norm === 'SYSTEM' || norm === 'SITE' ? norm : 'NONE';
    return { mutatedState: item.mutatedState, impactDomain: domain };
  }

  const eventType = (item.eventType || '').trim().toUpperCase();
  const decision = (item.decision || '').trim().toUpperCase();
  const actionId = (item.actionId || '').trim();

  if (
    eventType === 'PRE_ELEVATION_TRIAGE' ||
    eventType === 'MAINTENANCE_DEFERRED' ||
    eventType === 'SOAK_VERIFIED' ||
    decision === 'DEFERRED' ||
    decision === 'FAILED' ||
    decision === 'SUPPRESSED_BENIGN' ||
    decision === 'SUPPRESSED_OTTO_OWNED' ||
    decision === 'RECOVERED_ON_RETRY' ||
    decision === 'PROMOTED_CONFIRMED' ||
    decision === 'HEALTHY_VERIFIED' ||
    decision === 'SKIPPED'
  ) {
    return { mutatedState: false, impactDomain: 'NONE' };
  }

  if (
    eventType === 'SOAK_ROLLBACK' ||
    eventType === 'WAF_TTL_RECONCILE' ||
    eventType === 'WAF_LEASE_AUTO_REVERTED'
  ) {
    return { mutatedState: true, impactDomain: 'SITE' };
  }

  if (
    eventType === 'ACTION_EXECUTION' &&
    (decision === 'EXECUTED_L2' ||
      decision === 'EXECUTED_L3' ||
      decision === 'VERIFIED' ||
      decision === 'ROLLED_BACK')
  ) {
    if (actionId === 'run_gfs_backup' || actionId === 'stage_worktree_patch') {
      return { mutatedState: true, impactDomain: 'DATA' };
    }
    if (
      actionId === 'wsh_apt_dist_upgrade' ||
      actionId === 'wsh_reboot_host' ||
      actionId === 'prune_buildkit_cache'
    ) {
      return { mutatedState: true, impactDomain: 'SYSTEM' };
    }
    if (
      actionId === 'upgrade_cloudflared_tunnel' ||
      actionId === 'restart_container' ||
      actionId === 'restart_tier0_hard_down' ||
      actionId === 'rollback_n3_db_safe' ||
      actionId === 'renew_ssl_cert' ||
      actionId === 'apply_cf_temp_challenge' ||
      actionId === 'apply_cf_permanent_waf' ||
      actionId === 'deploy_verified_patch'
    ) {
      return { mutatedState: true, impactDomain: 'SITE' };
    }
    if (actionId === 'run_smoke_recheck' || actionId === 'create_bug_handoff') {
      return { mutatedState: false, impactDomain: 'NONE' };
    }
    return { mutatedState: true, impactDomain: 'SYSTEM' };
  }

  return { mutatedState: false, impactDomain: 'NONE' };
}

export function isStateChangingAction(item: OttoAutonomousActionItem): boolean {
  return classifyAutonomousImpact(item).mutatedState;
}

function isIssueOrRollbackAction(item: OttoAutonomousActionItem): boolean {
  const decision = (item.decision || '').trim().toUpperCase();
  return (
    decision === 'FAILED' ||
    decision === 'ROLLED_BACK' ||
    decision === 'PROMOTED_CONFIRMED' ||
    item.eventType === 'SOAK_ROLLBACK'
  );
}

export function filterAutonomousActions(
  items: OttoAutonomousActionItem[],
  filters: {
    category: string;
    search: string;
    onlyPrevented: boolean;
    scope?: AutonomousScopeFilter;
    impactDomain?: ImpactDomainFilter;
  }
): OttoAutonomousActionItem[] {
  const q = filters.search.trim().toLowerCase();
  const effectiveScope: AutonomousScopeFilter =
    filters.scope ?? (filters.onlyPrevented ? 'prevented' : 'all');
  const domainFilter: ImpactDomainFilter = filters.impactDomain ?? 'ALL';

  return items.filter((item) => {
    const impact = classifyAutonomousImpact(item);
    if (effectiveScope === 'changes' && !impact.mutatedState) {
      return false;
    }
    if (effectiveScope === 'prevented' && !item.preventedAlert) {
      return false;
    }
    if (effectiveScope === 'issues' && !isIssueOrRollbackAction(item)) {
      return false;
    }
    if (filters.onlyPrevented && !item.preventedAlert) {
      return false;
    }
    if (domainFilter !== 'ALL' && (!impact.mutatedState || impact.impactDomain !== domainFilter)) {
      return false;
    }
    if (filters.category !== 'ALL' && item.category !== filters.category) {
      return false;
    }
    if (!q) return true;
    const stepMatch = (item.reasoningSteps ?? []).some((s) => {
      if (
        s.title.toLowerCase().includes(q) ||
        s.detail.toLowerCase().includes(q) ||
        (s.payloadJson || '').toLowerCase().includes(q)
      ) {
        return true;
      }
      return (s.evidence ?? []).some(
        (kv) => kv.label.toLowerCase().includes(q) || kv.value.toLowerCase().includes(q)
      );
    });
    return (
      item.title.toLowerCase().includes(q) ||
      item.decision.toLowerCase().includes(q) ||
      item.reason.toLowerCase().includes(q) ||
      impact.impactDomain.toLowerCase().includes(q) ||
      (item.assetSlug || '').toLowerCase().includes(q) ||
      (item.actionId || '').toLowerCase().includes(q) ||
      stepMatch
    );
  });
}

function decisionBadgeVariant(
  item: OttoAutonomousActionItem
): 'success' | 'info' | 'warning' | 'danger' | 'neutral' {
  if (
    item.preventedAlert ||
    item.decision === 'HEALTHY_VERIFIED' ||
    item.decision === 'EXECUTED_L2' ||
    item.decision === 'EXECUTED_L3'
  ) {
    return 'success';
  }
  if (item.decision === 'PROMOTED_CONFIRMED') {
    return 'warning';
  }
  if (item.decision === 'FAILED' || item.decision === 'ROLLED_BACK') {
    return 'danger';
  }
  if (item.decision === 'EXPIRED_REVERTED' || item.decision === 'DEFERRED') {
    return 'info';
  }
  return 'neutral';
}

function decisionBadgeLabel(item: OttoAutonomousActionItem): string {
  switch (item.decision) {
    case 'SUPPRESSED_BENIGN':
      return 'Prevented Alert';
    case 'SUPPRESSED_OTTO_OWNED':
      return 'Otto-Owned (Suppressed)';
    case 'RECOVERED_ON_RETRY':
      return 'Recovered on Retry';
    case 'PROMOTED_CONFIRMED':
      return 'Confirmed Escalation';
    case 'EXECUTED_L2':
      return 'L2 Auto Executed';
    case 'EXECUTED_L3':
      return 'L3 Approved Execution';
    case 'DEFERRED':
      return 'Deferred to Window';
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

function impactBadgeMeta(domain: ImpactDomain): {
  label: string;
  className: string;
  icon: React.ReactNode;
} | null {
  switch (domain) {
    case 'SITE':
      return {
        label: 'Changed Site',
        className:
          'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/25',
        icon: <Globe className="w-3 h-3" />,
      };
    case 'SYSTEM':
      return {
        label: 'Changed System',
        className:
          'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/25',
        icon: <Server className="w-3 h-3" />,
      };
    case 'DATA':
      return {
        label: 'Changed Data',
        className:
          'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25',
        icon: <Database className="w-3 h-3" />,
      };
    default:
      return null;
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

export interface AutonomousReasoningModel {
  modeLabel: string;
  modeBadgeVariant: 'success' | 'info' | 'warning' | 'danger' | 'neutral';
  thinkingSummaryMd: string | null;
  steps: OttoAutonomousReasoningStep[];
  rawDetails: string | null;
}

function summarizePayloadText(raw?: string | null): string | null {
  const trimmed = (raw || '').trim();
  if (!trimmed) return null;
  const parsed = formatAutonomousReason(trimmed);
  return parsed.summary || trimmed;
}

function buildFallbackReasoningSteps(
  item: OttoAutonomousActionItem,
  formattedSummary: string
): OttoAutonomousReasoningStep[] {
  const target = item.assetSlug || 'system';
  const verdictStatus =
    item.decision === 'FAILED' || item.decision === 'ROLLED_BACK'
      ? 'FAILED'
      : item.decision === 'PROMOTED_CONFIRMED'
      ? 'WARN'
      : 'OK';

  return [
    {
      stepType: 'TRIGGER',
      title: 'Trigger Signal Observed',
      detail: `Otto evaluated '${item.actionId || item.eventType}' for ${target}.`,
      status: 'OK',
    },
    {
      stepType: 'CHECK',
      title:
        item.category === 'PRE_ELEVATION_TRIAGE'
          ? 'Pre-Elevation Verification Gate ($0 LLM)'
          : 'Policy Kernel & Runtime Validation',
      detail:
        item.category === 'PRE_ELEVATION_TRIAGE'
          ? `Verified live telemetry before alerting or escalating ${target}.`
          : `Validated Kill-Switch, Circuit Breaker, cooldowns, and invariants for ${target}.`,
      status: 'OK',
    },
    {
      stepType: 'VERDICT',
      title: `Decision: ${item.decision}`,
      detail: formattedSummary,
      status: verdictStatus,
    },
  ];
}

export function buildAutonomousReasoningModel(
  item: OttoAutonomousActionItem,
  traceDetail?: OttoTraceDetailDto | null
): AutonomousReasoningModel {
  const formatted = formatAutonomousReason(item.reason);

  const traceSteps = traceDetail?.steps ?? [];
  const traceThoughts = traceSteps
    .map((s) => (s.thinkingSummaryMd || '').trim())
    .filter(Boolean);

  const thinkingSummaryMd =
    (traceThoughts.length > 0 ? traceThoughts.join('\n\n') : null) ??
    (item.thinkingSummaryMd && item.thinkingSummaryMd.trim()
      ? item.thinkingSummaryMd.trim()
      : null);

  const rawSteps: OttoAutonomousReasoningStep[] =
    traceSteps.length > 0
      ? traceSteps.map((s) => ({
          stepType: s.stepType,
          title: s.title,
          detail:
            (s.thinkingSummaryMd && s.thinkingSummaryMd.trim()) ||
            summarizePayloadText(s.structuredPayloadJson) ||
            s.title,
          status: s.status,
          durationMs: s.durationMs,
          evidence: parseTraceStepEvidence(s.structuredPayloadJson),
          payloadJson: s.structuredPayloadJson ?? null,
          createdAt: s.createdAt,
        }))
      : item.reasoningSteps && item.reasoningSteps.length > 0
      ? item.reasoningSteps
      : buildFallbackReasoningSteps(item, formatted.summary);

  const steps: OttoAutonomousReasoningStep[] = rawSteps.map((s) => {
    const normalized = normalizeTraceStepPresentation(s);
    return {
      ...s,
      title: normalized.headline,
      detail: normalized.detail,
      evidence: normalized.evidence,
      payloadJson: normalized.prettyPayload ?? s.payloadJson ?? null,
    };
  });

  const hasLlmThinking =
    Boolean(thinkingSummaryMd) ||
    item.evaluationMode === 'LLM_AND_POLICY' ||
    steps.some((s) => s.stepType.toUpperCase() === 'LLM_THINKING');

  const isPolicyMode =
    item.evaluationMode === 'POLICY_KERNEL' ||
    Boolean(item.traceRunId) ||
    item.category === 'L2_SELF_HEAL' ||
    item.category === 'SOAK_GUARD' ||
    item.category === 'WAF_AUTO_DEFENSE';

  const modeLabel = hasLlmThinking
    ? 'Deep-Thinking + Policy Kernel'
    : isPolicyMode
    ? 'Policy Kernel Guard'
    : 'Deterministic Gate · $0 LLM';

  const modeBadgeVariant: 'success' | 'info' | 'neutral' = hasLlmThinking
    ? 'info'
    : isPolicyMode
    ? 'neutral'
    : 'success';

  const tracePayloadFallback =
    traceSteps
      .map((s) => (s.structuredPayloadJson || '').trim())
      .filter(Boolean)
      .pop() || null;

  return {
    modeLabel,
    modeBadgeVariant,
    thinkingSummaryMd,
    steps,
    rawDetails: formatted.rawDetails ?? tracePayloadFallback,
  };
}

function stepStatusVariant(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
  const up = status.trim().toUpperCase();
  if (up === 'OK' || up === 'PASS' || up === 'VERIFIED' || up === 'COMPLETED') return 'success';
  if (up === 'FAILED' || up === 'BLOCKED' || up === 'ERROR') return 'danger';
  if (up === 'WARN' || up === 'DEFERRED') return 'warning';
  return 'neutral';
}

function formatJsonPretty(raw?: string | null): string | null {
  const trimmed = (raw || '').trim();
  if (!trimmed) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return trimmed;
  }
}

function aggregateStepEvidence(steps: OttoAutonomousReasoningStep[]): OttoReasoningEvidenceKv[] {
  const seen = new Set<string>();
  const out: OttoReasoningEvidenceKv[] = [];
  for (const step of steps) {
    for (const kv of step.evidence ?? []) {
      const key = `${kv.label}:${kv.value}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push(kv);
      }
    }
  }
  return out;
}

export const OttoSelfHealsPanel: React.FC<OttoSelfHealsPanelProps> = ({
  overview,
  isLoading = false,
  initialExpandedIds = [],
  initialVerbosity = 'detailed',
  initialDeepDiveItemId = null,
  initialScope = 'all',
  initialImpactDomain = 'ALL',
  onRefresh,
  onInspectTrace,
  onAskOtto,
}) => {
  const [scopeFilter, setScopeFilter] = useState<AutonomousScopeFilter>(initialScope);
  const [impactDomainFilter, setImpactDomainFilter] =
    useState<ImpactDomainFilter>(initialImpactDomain);
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [onlyPrevented, setOnlyPrevented] = useState<boolean>(initialScope === 'prevented');
  const [verbosity, setVerbosity] = useState<ReasoningVerbosity>(initialVerbosity);
  const [expandedDetailIds, setExpandedDetailIds] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    for (const id of initialExpandedIds) {
      initial[id] = true;
    }
    return initial;
  });
  const [expandedStepKeys, setExpandedStepKeys] = useState<Record<string, boolean>>({});
  const [deepDiveItemId, setDeepDiveItemId] = useState<string | null>(initialDeepDiveItemId);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [traceDetailsById, setTraceDetailsById] = useState<Record<string, OttoTraceDetailDto | null>>({});
  const [loadingTraceIds, setLoadingTraceIds] = useState<Record<string, boolean>>({});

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

  const allItems = overview?.items ?? [];

  const scopeMetrics = useMemo(() => {
    let changesTotal = 0;
    let siteCount = 0;
    let systemCount = 0;
    let dataCount = 0;
    let preventedCount = 0;
    let issuesCount = 0;

    for (const item of allItems) {
      const impact = classifyAutonomousImpact(item);
      if (impact.mutatedState) {
        changesTotal += 1;
        if (impact.impactDomain === 'SITE') siteCount += 1;
        else if (impact.impactDomain === 'SYSTEM') systemCount += 1;
        else if (impact.impactDomain === 'DATA') dataCount += 1;
      }
      if (item.preventedAlert) preventedCount += 1;
      if (isIssueOrRollbackAction(item)) issuesCount += 1;
    }
    return {
      total: allItems.length,
      changesTotal,
      siteCount,
      systemCount,
      dataCount,
      preventedCount,
      issuesCount,
    };
  }, [allItems]);

  const triageFlows = useMemo(() => {
    const flows = overview?.byFlowCounts ?? [];
    return flows.filter((f) => PRE_ELEVATION_FLOW_IDS.has(f.flowId));
  }, [overview?.byFlowCounts]);

  const filteredItems = useMemo(() => {
    return filterAutonomousActions(allItems, {
      category: categoryFilter,
      search: searchQuery,
      onlyPrevented,
      scope: scopeFilter,
      impactDomain: impactDomainFilter,
    });
  }, [allItems, categoryFilter, searchQuery, onlyPrevented, scopeFilter, impactDomainFilter]);

  const ensureTraceLoaded = (traceRunId?: string | null) => {
    if (!traceRunId) return;
    if (traceRunId in traceDetailsById || loadingTraceIds[traceRunId]) return;
    setLoadingTraceIds((prev) => ({ ...prev, [traceRunId]: true }));
    void invoke<OttoTraceDetailDto | null>('get_otto_trace_detail', { traceRunId })
      .then((res) => {
        setTraceDetailsById((prev) => ({ ...prev, [traceRunId]: res ?? null }));
      })
      .catch(() => {
        setTraceDetailsById((prev) => ({ ...prev, [traceRunId]: null }));
      })
      .finally(() => {
        setLoadingTraceIds((prev) => ({ ...prev, [traceRunId]: false }));
      });
  };

  const applyScopeChange = (nextScope: AutonomousScopeFilter) => {
    setScopeFilter(nextScope);
    setOnlyPrevented(nextScope === 'prevented');
    if (nextScope !== 'changes') {
      setImpactDomainFilter('ALL');
    } else {
      const firstChange = allItems.find((i) => isStateChangingAction(i));
      if (firstChange) {
        setExpandedDetailIds((prev) =>
          Object.values(prev).some(Boolean) ? prev : { ...prev, [firstChange.id]: true }
        );
        if (firstChange.traceRunId) {
          ensureTraceLoaded(firstChange.traceRunId);
        }
      }
    }
  };

  const resetAllFilters = () => {
    setScopeFilter('all');
    setImpactDomainFilter('ALL');
    setCategoryFilter('ALL');
    setSearchQuery('');
    setOnlyPrevented(false);
  };

  const hasActiveFilter =
    scopeFilter !== 'all' ||
    impactDomainFilter !== 'ALL' ||
    categoryFilter !== 'ALL' ||
    searchQuery.trim().length > 0 ||
    onlyPrevented;

  const toggleDetails = (item: OttoAutonomousActionItem) => {
    const nextExpanded = !expandedDetailIds[item.id];
    setExpandedDetailIds((prev) => ({ ...prev, [item.id]: nextExpanded }));
    if (nextExpanded && item.traceRunId) {
      ensureTraceLoaded(item.traceRunId);
    }
  };

  const toggleStepDrillDown = (stepKey: string) => {
    setExpandedStepKeys((prev) => ({ ...prev, [stepKey]: !prev[stepKey] }));
  };

  const openStepFromPreview = (item: OttoAutonomousActionItem, stepIndex: number) => {
    setExpandedDetailIds((prev) => ({ ...prev, [item.id]: true }));
    setExpandedStepKeys((prev) => ({ ...prev, [`${item.id}-step-${stepIndex}`]: true }));
    if (item.traceRunId) {
      ensureTraceLoaded(item.traceRunId);
    }
  };

  const openDeepDive = (item: OttoAutonomousActionItem) => {
    setDeepDiveItemId(item.id);
    if (item.traceRunId) {
      ensureTraceLoaded(item.traceRunId);
    }
  };

  const copyPayloadText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(key);
      setTimeout(() => setCopiedId((curr) => (curr === key ? null : curr)), 2000);
    } catch {
      // ignore clipboard errors in non-browser test envs
    }
  };

  const deepDiveItem = useMemo(
    () => (deepDiveItemId ? (overview?.items ?? []).find((i) => i.id === deepDiveItemId) ?? null : null),
    [deepDiveItemId, overview?.items]
  );

  const areAllFilteredExpanded =
    filteredItems.length > 0 && filteredItems.every((item) => Boolean(expandedDetailIds[item.id]));

  const handleToggleExpandAll = () => {
    if (areAllFilteredExpanded) {
      setExpandedDetailIds({});
    } else {
      const next: Record<string, boolean> = { ...expandedDetailIds };
      for (const item of filteredItems) {
        next[item.id] = true;
        if (item.traceRunId) {
          ensureTraceLoaded(item.traceRunId);
        }
      }
      setExpandedDetailIds(next);
    }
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

        {/* 4-Card Interactive KPI Filter Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 mt-4">
          <button
            type="button"
            aria-pressed={scopeFilter === 'prevented'}
            onClick={() => applyScopeChange(scopeFilter === 'prevented' ? 'all' : 'prevented')}
            className={`text-left rounded-xl border bg-slate-50 dark:bg-slate-950 p-3.5 transition-all cursor-pointer ${
              scopeFilter === 'prevented'
                ? 'border-[var(--color-brand)] ring-2 ring-[var(--color-brand)]'
                : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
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
          </button>

          <button
            type="button"
            data-testid="kpi-changes-applied"
            aria-pressed={scopeFilter === 'changes'}
            onClick={() => applyScopeChange(scopeFilter === 'changes' ? 'all' : 'changes')}
            className={`text-left rounded-xl border bg-slate-50 dark:bg-slate-950 p-3.5 transition-all cursor-pointer ${
              scopeFilter === 'changes'
                ? 'border-[var(--color-brand)] ring-2 ring-[var(--color-brand)]'
                : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span>Changes Applied</span>
              <Wrench className="w-3.5 h-3.5 text-[var(--color-brand-text)]" />
            </div>
            <div className="mt-1 text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {summary.stateChangesCount ?? scopeMetrics.changesTotal}
            </div>
            <div className="mt-0.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              L2 Self-Heals: {summary.l2SelfHealsCount} · Data / System / Site
            </div>
          </button>

          <button
            type="button"
            aria-pressed={categoryFilter === 'SOAK_GUARD' && scopeFilter === 'all'}
            onClick={() => {
              if (categoryFilter === 'SOAK_GUARD') {
                setCategoryFilter('ALL');
              } else {
                setScopeFilter('all');
                setImpactDomainFilter('ALL');
                setOnlyPrevented(false);
                setCategoryFilter('SOAK_GUARD');
              }
            }}
            className={`text-left rounded-xl border bg-slate-50 dark:bg-slate-950 p-3.5 transition-all cursor-pointer ${
              categoryFilter === 'SOAK_GUARD' && scopeFilter === 'all'
                ? 'border-[var(--color-brand)] ring-2 ring-[var(--color-brand)]'
                : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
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
          </button>

          <button
            type="button"
            aria-pressed={scopeFilter === 'issues'}
            onClick={() => applyScopeChange(scopeFilter === 'issues' ? 'all' : 'issues')}
            className={`text-left rounded-xl border bg-slate-50 dark:bg-slate-950 p-3.5 transition-all cursor-pointer ${
              scopeFilter === 'issues'
                ? 'border-[var(--color-brand)] ring-2 ring-[var(--color-brand)]'
                : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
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
          </button>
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
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-2.5">
            {triageFlows.map((flow) => (
              <div
                key={flow.flowId}
                data-testid={`triage-flow-${flow.flowId}`}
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
        {/* Quick Scope Filter + Live Counts */}
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div data-testid="autonomous-scope-filter" className="flex flex-wrap items-center gap-2">
            <SegmentedControl<AutonomousScopeFilter>
              activeVariant="brand"
              size="sm"
              value={scopeFilter}
              onChange={applyScopeChange}
              options={[
                { value: 'all', label: `All Activity (${scopeMetrics.total})` },
                { value: 'changes', label: `Changes Made (${scopeMetrics.changesTotal})` },
                { value: 'prevented', label: `Prevented Alerts (${scopeMetrics.preventedCount})` },
                { value: 'issues', label: `Issues & Rollbacks (${scopeMetrics.issuesCount})` },
              ]}
            />
          </div>

          <div className="flex items-center gap-2.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            <span>
              Showing {filteredItems.length} of {allItems.length}
            </span>
            {hasActiveFilter && (
              <button
                type="button"
                onClick={resetAllFilters}
                className="btn-ghost text-xs px-2.5 py-1 min-h-[32px] inline-flex items-center gap-1 whitespace-nowrap flex-shrink-0"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset Filters</span>
              </button>
            )}
          </div>
        </div>

        {/* Impact Domain Sub-Filter when inspecting Changes Made */}
        {(scopeFilter === 'changes' || impactDomainFilter !== 'ALL') && (
          <div
            data-testid="impact-domain-filter"
            className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3 py-2"
          >
            <span className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mr-1">
              Mutation Scope:
            </span>
            {(
              [
                {
                  id: 'ALL' as const,
                  label: `All Changes (${scopeMetrics.changesTotal})`,
                  icon: null,
                },
                {
                  id: 'SITE' as const,
                  label: `Site & Ingress (${scopeMetrics.siteCount})`,
                  icon: <Globe className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />,
                },
                {
                  id: 'SYSTEM' as const,
                  label: `System & Host (${scopeMetrics.systemCount})`,
                  icon: <Server className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />,
                },
                {
                  id: 'DATA' as const,
                  label: `Data & Backups (${scopeMetrics.dataCount})`,
                  icon: <Database className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />,
                },
              ] as const
            ).map((opt) => {
              const active = impactDomainFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setImpactDomainFilter(opt.id)}
                  className={`${
                    active ? 'btn-tonal ring-1 ring-[var(--color-brand)]' : 'btn-secondary'
                  } text-xs px-3 py-1.5 min-h-[34px] inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 tabular-nums`}
                >
                  {opt.icon}
                  <span>{opt.label}</span>
                </button>
              );
            })}
          </div>
        )}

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
                placeholder="Search action, target, version, output..."
                className="pl-8 pr-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-[var(--color-brand-ring)] min-h-[40px] w-60"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div data-testid="reasoning-verbosity-control" className="flex items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Verbosity:
              </span>
              <SegmentedControl<ReasoningVerbosity>
                activeVariant="brand"
                size="sm"
                value={verbosity}
                onChange={setVerbosity}
                options={[
                  { value: 'compact', label: 'Compact' },
                  { value: 'detailed', label: 'Detailed' },
                  { value: 'verbose', label: 'Verbose' },
                ]}
              />
            </div>
            {filteredItems.length > 0 && (
              <button
                type="button"
                onClick={handleToggleExpandAll}
                className="btn-secondary text-xs px-3 py-1.5 min-h-[36px] flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              >
                {areAllFilteredExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5" />
                )}
                <span>{areAllFilteredExpanded ? 'Collapse All' : 'Expand All Reasoning'}</span>
              </button>
            )}
            <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
              Prevented Alerts Only
            </span>
            <ToggleSwitch
              checked={onlyPrevented}
              onChange={(checked) => {
                setOnlyPrevented(checked);
                if (checked) {
                  setScopeFilter('prevented');
                  setImpactDomainFilter('ALL');
                } else if (scopeFilter === 'prevented') {
                  setScopeFilter('all');
                }
              }}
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
              const loadedTrace = item.traceRunId ? traceDetailsById[item.traceRunId] : undefined;
              const isLoadingTrace = Boolean(item.traceRunId && loadingTraceIds[item.traceRunId]);
              const reasoning = buildAutonomousReasoningModel(item, loadedTrace);
              const impact = classifyAutonomousImpact(item);
              const impactBadge = impact.mutatedState ? impactBadgeMeta(impact.impactDomain) : null;
              const execDurationLabel = formatExecutionDuration(item.executionDurationMs);
              return (
                <div
                  key={item.id}
                  className={`rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5 space-y-2.5 ${
                    impact.mutatedState ? 'border-l-4 border-l-[var(--color-brand)]' : ''
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div
                      className="space-y-1.5 min-w-0 flex-1 cursor-pointer"
                      onClick={() => toggleDetails(item)}
                      title="Click to expand or collapse Otto's execution & reasoning"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge
                          label={decisionBadgeLabel(item)}
                          variant={decisionBadgeVariant(item)}
                        />
                        {impactBadge && (
                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border text-[11px] font-semibold ${impactBadge.className}`}
                          >
                            {impactBadge.icon}
                            <span>{impactBadge.label}</span>
                          </span>
                        )}
                        <StatusBadge
                          label={categoryBadgeLabel(item.category)}
                          variant="neutral"
                        />
                        {item.assetSlug && (
                          <span className="px-2 py-0.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                            {item.assetSlug}
                          </span>
                        )}
                        {execDurationLabel && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
                            <Clock className="w-3 h-3 text-slate-400" />
                            <span>{execDurationLabel}</span>
                          </span>
                        )}
                      </div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {item.title}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 break-words">
                        {formatted.summary}
                      </p>
                      {impact.mutatedState && reasoning.steps.length > 0 && (
                        <div
                          data-testid={`execution-flow-strip-${item.id}`}
                          className="flex flex-wrap items-center gap-1.5 pt-1"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {reasoning.steps.map((step, sIdx) => {
                            const stepDur = formatExecutionDuration(step.durationMs);
                            return (
                              <button
                                key={`${item.id}-preview-step-${sIdx}`}
                                type="button"
                                onClick={() => openStepFromPreview(item, sIdx)}
                                title={step.title}
                                className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-[var(--color-brand)] text-[11px] font-mono text-slate-700 dark:text-slate-300 transition-colors cursor-pointer whitespace-nowrap flex-shrink-0 tabular-nums"
                              >
                                <span className="font-bold text-[var(--color-brand-text)]">
                                  {sIdx + 1}.
                                </span>
                                <span className="max-w-[180px] truncate">{step.stepType}</span>
                                {stepDur && (
                                  <span className="text-slate-500 dark:text-slate-400">
                                    · {stepDur}
                                  </span>
                                )}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-col items-end gap-2 flex-shrink-0">
                      <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 text-right">
                        <div>{formatRelativeTime(item.createdAt)}</div>
                        <div>{formatLocalDateTime(item.createdAt)}</div>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          data-testid={`selfheal-expand-${item.id}`}
                          aria-expanded={isExpanded}
                          onClick={() => toggleDetails(item)}
                          className="btn-tonal text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" />
                          )}
                          <BrainCircuit className="w-3.5 h-3.5" />
                          <span>{impact.mutatedState ? 'Execution Flow' : 'Reasoning'}</span>
                        </button>
                        {item.traceRunId ? (
                          <button
                            type="button"
                            onClick={() => onInspectTrace(item.traceRunId!)}
                            className="btn-secondary text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>Inspect Trace</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            data-testid={`selfheal-deepdive-${item.id}`}
                            onClick={() => openDeepDive(item)}
                            className="btn-secondary text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <Layers className="w-3.5 h-3.5" />
                            <span>Deep Dive</span>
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
                            className="btn-ghost text-xs px-2.5 py-1.5 min-h-[36px] flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <Sparkles className="w-3.5 h-3.5" />
                            <span>Ask Otto</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>

                  {isExpanded && (
                    <div
                      data-testid={`selfheal-reasoning-${item.id}`}
                      className="mt-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
                        <div className="flex flex-wrap items-center gap-2">
                          <BrainCircuit className="w-4 h-4 text-[var(--color-accent-text)] shrink-0" />
                          <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                            Otto&apos;s Reasoning Chain
                          </span>
                          <StatusBadge
                            label={reasoning.modeLabel}
                            variant={reasoning.modeBadgeVariant}
                          />
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          <span>
                            {loadedTrace?.run?.modelUsed
                              ? `${loadedTrace.run.modelUsed} · ${loadedTrace.run.durationMs}ms`
                              : item.traceRunId
                              ? `Trace ${item.traceRunId}`
                              : `Audit ${item.id}`}
                          </span>
                          <button
                            type="button"
                            onClick={() => openDeepDive(item)}
                            className="btn-ghost text-[11px] px-2 py-1 inline-flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <Layers className="w-3 h-3" />
                            <span>Forensic Drawer</span>
                          </button>
                        </div>
                      </div>

                      {isLoadingTrace && (
                        <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                          Loading full trace reasoning steps...
                        </div>
                      )}

                      {/* Plain-English Takeaway Callout */}
                      {(() => {
                        const isActionable =
                          item.decision === 'PROMOTED_CONFIRMED' ||
                          item.decision === 'FAILED' ||
                          item.decision === 'ROLLED_BACK' ||
                          item.decision === 'DEFERRED';
                        const suggestedNextStep =
                          item.decision === 'PROMOTED_CONFIRMED'
                            ? 'Action needed: Otto confirmed this issue persists after re-checking — review the alert and remediate or approve a follow-up fix.'
                            : item.decision === 'FAILED'
                            ? 'Action needed: Automatic execution failed — inspect the error output below or hand off to Antigravity.'
                            : item.decision === 'ROLLED_BACK'
                            ? 'Review recommended: Otto rolled this change back automatically to keep the service healthy — verify root cause before retrying.'
                            : item.decision === 'DEFERRED'
                            ? 'No immediate action needed: Otto queued this change for the next maintenance window (or execute manually if urgent).'
                            : item.preventedAlert
                            ? 'No action needed: Otto verified this was transient/owned and prevented an unnecessary alert.'
                            : 'No action needed: Otto completed this step and recorded the outcome below.';
                        return (
                          <div
                            data-testid={`selfheal-takeaway-${item.id}`}
                            className={`rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 grid grid-cols-1 md:grid-cols-2 gap-3 ${
                              isActionable
                                ? 'border-l-4 border-l-amber-500'
                                : 'border-l-4 border-l-emerald-500'
                            }`}
                          >
                            <div className="space-y-0.5">
                              <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                                What Was Found / Done
                              </div>
                              <p className="text-xs leading-relaxed text-slate-800 dark:text-slate-200">
                                {formatted.summary}
                              </p>
                            </div>
                            <div className="space-y-0.5">
                              <div
                                className={`text-[10px] font-mono font-bold uppercase tracking-wider ${
                                  isActionable
                                    ? 'text-amber-700 dark:text-amber-400'
                                    : 'text-emerald-700 dark:text-emerald-400'
                                }`}
                              >
                                Suggested Next Step
                              </div>
                              <p className="text-xs leading-relaxed text-slate-800 dark:text-slate-200">
                                {suggestedNextStep}
                              </p>
                            </div>
                          </div>
                        );
                      })()}

                      {reasoning.thinkingSummaryMd && verbosity !== 'compact' && (
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 space-y-1.5">
                          <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-accent-text)]">
                            Deep-Thinking Summary
                          </div>
                          <OttoMarkdownRenderer
                            markdown={reasoning.thinkingSummaryMd}
                            variant="thinking"
                          />
                        </div>
                      )}

                      <div className="space-y-2">
                        {reasoning.steps.map((step, idx) => {
                          const stepKey = `${item.id}-step-${idx}`;
                          const isStepOpen = verbosity === 'verbose' || Boolean(expandedStepKeys[stepKey]);
                          const presented = normalizeTraceStepPresentation(step);
                          const stepEvidence = presented.evidence;
                          const prettyPayload = presented.prettyPayload ?? formatJsonPretty(step.payloadJson);
                          const hasDrilldown =
                            stepEvidence.length > 0 ||
                            Boolean(prettyPayload) ||
                            Boolean(presented.commandOutput);

                          return (
                            <div
                              key={stepKey}
                              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 overflow-hidden"
                            >
                              <button
                                type="button"
                                data-testid={`reasoning-step-${item.id}-${idx}`}
                                aria-expanded={isStepOpen}
                                onClick={() => hasDrilldown && toggleStepDrillDown(stepKey)}
                                className={`w-full text-left flex items-start gap-2.5 p-2.5 transition-colors ${
                                  hasDrilldown
                                    ? 'hover:bg-slate-100/80 dark:hover:bg-slate-900/80 cursor-pointer'
                                    : 'cursor-default'
                                }`}
                              >
                                <span className="w-5 h-5 rounded-full bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-[11px] font-mono font-bold text-slate-700 dark:text-slate-300 flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                                  {idx + 1}
                                </span>
                                <div className="min-w-0 flex-1 space-y-1.5">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <span className="px-1.5 py-0.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[10px] font-mono font-semibold text-slate-600 dark:text-slate-300">
                                        {step.stepType}
                                      </span>
                                      <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                                        {presented.headline}
                                      </span>
                                    </div>
                                    <div className="flex items-center gap-1.5 shrink-0 tabular-nums">
                                      {typeof step.durationMs === 'number' && (
                                        <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                                          {step.durationMs}ms
                                        </span>
                                      )}
                                      <StatusBadge
                                        label={step.status}
                                        variant={stepStatusVariant(step.status)}
                                      />
                                      {hasDrilldown && (
                                        isStepOpen ? (
                                          <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                                        ) : (
                                          <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                                        )
                                      )}
                                    </div>
                                  </div>
                                  <p
                                    className={`text-xs text-slate-600 dark:text-slate-300 break-words ${
                                      verbosity === 'compact' ? 'line-clamp-1' : ''
                                    }`}
                                  >
                                    {presented.detail}
                                  </p>
                                  {verbosity !== 'compact' && stepEvidence.length > 0 && (
                                    <div
                                      data-testid={`step-evidence-${item.id}-${idx}`}
                                      className="flex flex-wrap items-center gap-1.5 pt-0.5"
                                    >
                                      {stepEvidence.map((kv, kvIdx) => (
                                        <span
                                          key={`${stepKey}-kv-${kvIdx}`}
                                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-mono tabular-nums ${evidenceToneClass(kv.tone)}`}
                                        >
                                          <span className="opacity-75">{kv.label}:</span>
                                          <span className="font-semibold">{kv.value}</span>
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              </button>

                              {verbosity !== 'compact' && presented.commandOutput && (
                                <div className="px-3 pb-2.5 pt-2 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                                      Command / Verification Output
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => void copyPayloadText(`${stepKey}-out`, presented.commandOutput!)}
                                      className="btn-ghost text-[11px] px-2 py-0.5 inline-flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                                    >
                                      {copiedId === `${stepKey}-out` ? (
                                        <Check className="w-3 h-3 text-emerald-500" />
                                      ) : (
                                        <Copy className="w-3 h-3" />
                                      )}
                                      <span>{copiedId === `${stepKey}-out` ? 'Copied' : 'Copy Output'}</span>
                                    </button>
                                  </div>
                                  <pre className="p-3 rounded-lg bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto max-h-64 overflow-y-auto whitespace-pre-wrap">
                                    {presented.commandOutput}
                                  </pre>
                                </div>
                              )}

                              {isStepOpen && hasDrilldown && (
                                <div className="px-3 pb-3 pt-2 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-2.5">
                                  {stepEvidence.length > 0 && (
                                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-1.5 text-[11px] font-mono tabular-nums">
                                      {stepEvidence.map((kv, kvIdx) => (
                                        <div
                                          key={`${stepKey}-tbl-${kvIdx}`}
                                          className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                                        >
                                          <span className="text-slate-500 dark:text-slate-400 truncate">
                                            {kv.label}
                                          </span>
                                          <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                                            {kv.value}
                                          </span>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                  {prettyPayload && (
                                    <div className="space-y-1">
                                      <div className="flex items-center justify-between gap-2">
                                        <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                                          Step Telemetry Payload (JSON)
                                        </span>
                                        <button
                                          type="button"
                                          onClick={() => void copyPayloadText(stepKey, prettyPayload)}
                                          className="btn-ghost text-[11px] px-2 py-0.5 inline-flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                                        >
                                          {copiedId === stepKey ? (
                                            <Check className="w-3 h-3 text-emerald-500" />
                                          ) : (
                                            <Copy className="w-3 h-3" />
                                          )}
                                          <span>{copiedId === stepKey ? 'Copied' : 'Copy JSON'}</span>
                                        </button>
                                      </div>
                                      <pre className="p-3 rounded-lg bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto max-h-64 overflow-y-auto whitespace-pre-wrap">
                                        {prettyPayload}
                                      </pre>
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>

                      {reasoning.rawDetails && verbosity !== 'compact' && (
                        <div className="space-y-1">
                          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                            Raw Execution / Telemetry Output
                          </div>
                          <pre className="p-3 rounded-lg bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto whitespace-pre-wrap">
                            {reasoning.rawDetails}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Solid M3 Forensic Deep-Dive Slide-Over Drawer */}
      {deepDiveItem && (() => {
        const ddFormatted = formatAutonomousReason(deepDiveItem.reason);
        const ddTrace = deepDiveItem.traceRunId ? traceDetailsById[deepDiveItem.traceRunId] : undefined;
        const ddModel = buildAutonomousReasoningModel(deepDiveItem, ddTrace);
        const ddEvidence = aggregateStepEvidence(ddModel.steps);
        const ddBundleJson = JSON.stringify(
          {
            auditItem: deepDiveItem,
            reasoningMode: ddModel.modeLabel,
            traceRun: ddTrace?.run ?? null,
            steps: ddModel.steps,
          },
          null,
          2
        );

        return (
          <div
            className="fixed inset-0 z-[85] bg-slate-900/80 backdrop-blur-sm flex justify-end"
            onClick={() => setDeepDiveItemId(null)}
            role="dialog"
            aria-modal="true"
            aria-label="Otto Forensic Reasoning Inspector"
            data-testid="otto-reasoning-deepdive-drawer"
          >
            <div
              className="w-full max-w-3xl h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 bg-white dark:bg-slate-900 shrink-0">
                <div className="flex items-center gap-2.5 min-w-0">
                  <BrainCircuit className="w-5 h-5 text-[var(--color-accent-text)] shrink-0" />
                  <div className="min-w-0">
                    <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 truncate">
                      {deepDiveItem.title}
                    </h2>
                    <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                      {deepDiveItem.traceRunId
                        ? `Trace ${deepDiveItem.traceRunId} · Audit ${deepDiveItem.id}`
                        : `Audit ${deepDiveItem.id}`}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void copyPayloadText('deepdive-json', ddBundleJson)}
                    className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                  >
                    {copiedId === 'deepdive-json' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-500" />
                    ) : (
                      <FileCode2 className="w-3.5 h-3.5" />
                    )}
                    <span>{copiedId === 'deepdive-json' ? 'Copied JSON' : 'Copy Forensic JSON'}</span>
                  </button>
                  {onAskOtto && (
                    <button
                      type="button"
                      onClick={() => {
                        setDeepDiveItemId(null);
                        onAskOtto({
                          kind: 'general',
                          originView: 'agent',
                          entityId: deepDiveItem.id,
                          title: deepDiveItem.title,
                          severity:
                            deepDiveItem.decision === 'PROMOTED_CONFIRMED'
                              ? 'HIGH'
                              : deepDiveItem.decision === 'FAILED'
                              ? 'MEDIUM'
                              : 'LOW',
                          summary: ddFormatted.summary,
                          metadata: {
                            category: deepDiveItem.category,
                            eventType: deepDiveItem.eventType,
                            actionId: deepDiveItem.actionId ?? null,
                            assetSlug: deepDiveItem.assetSlug ?? null,
                            decision: deepDiveItem.decision,
                            evidence: ddEvidence,
                          },
                          starterPrompts: [
                            `Explain Otto's reasoning for '${deepDiveItem.title}' (${deepDiveItem.decision}) and whether any policy threshold should change.`,
                          ],
                        });
                      }}
                      className="btn-tonal text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      <span>Ask Otto</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setDeepDiveItemId(null)}
                    aria-label="Close Forensic Reasoning Drawer"
                    className="p-2 rounded-xl text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>

              <div className="flex-1 overflow-y-auto p-5 space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 tabular-nums">
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                      Decision
                    </div>
                    <div className="mt-1">
                      <StatusBadge
                        label={decisionBadgeLabel(deepDiveItem)}
                        variant={decisionBadgeVariant(deepDiveItem)}
                      />
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                      Evaluation Mode
                    </div>
                    <div className="mt-1 text-xs font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {ddModel.modeLabel}
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                      Action / Target
                    </div>
                    <div className="mt-1 text-xs font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {deepDiveItem.actionId || deepDiveItem.eventType} · {deepDiveItem.assetSlug || 'system'}
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                      Timestamp
                    </div>
                    <div className="mt-1 text-xs font-mono text-slate-900 dark:text-slate-100 flex items-center gap-1">
                      <Clock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span className="truncate">{formatLocalDateTime(deepDiveItem.createdAt)}</span>
                    </div>
                  </div>
                </div>

                {ddEvidence.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                      Evaluated Evidence Matrix ({ddEvidence.length} signals)
                    </h3>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 tabular-nums">
                      {ddEvidence.map((kv, kvIdx) => (
                        <div
                          key={`dd-ev-${kvIdx}`}
                          className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-xs font-mono"
                        >
                          <span className="text-slate-500 dark:text-slate-400 truncate">{kv.label}</span>
                          <span
                            className={`px-2 py-0.5 rounded border text-[11px] font-semibold truncate ${evidenceToneClass(kv.tone)}`}
                          >
                            {kv.value}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {ddModel.thinkingSummaryMd && (
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3.5 space-y-1.5">
                    <div className="text-[11px] font-bold uppercase tracking-wider text-[var(--color-accent-text)]">
                      Native Gemini Deep-Thinking Rundown
                    </div>
                    <OttoMarkdownRenderer markdown={ddModel.thinkingSummaryMd} variant="thinking" />
                  </div>
                )}

                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                      Step-by-Step Forensic Chain ({ddModel.steps.length} steps)
                    </h3>
                    <SegmentedControl<ReasoningVerbosity>
                      activeVariant="brand"
                      size="sm"
                      value={verbosity}
                      onChange={setVerbosity}
                      options={[
                        { value: 'compact', label: 'Compact' },
                        { value: 'detailed', label: 'Detailed' },
                        { value: 'verbose', label: 'Verbose' },
                      ]}
                    />
                  </div>

                  {ddModel.steps.map((step, idx) => {
                    const presented = normalizeTraceStepPresentation(step);
                    const pretty = presented.prettyPayload ?? formatJsonPretty(step.payloadJson);
                    return (
                      <div
                        key={`dd-step-${idx}`}
                        className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="w-6 h-6 rounded-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-[11px] font-mono font-bold flex items-center justify-center tabular-nums text-slate-700 dark:text-slate-300 shrink-0">
                              {idx + 1}
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[10px] font-mono font-semibold text-slate-600 dark:text-slate-300">
                              {step.stepType}
                            </span>
                            <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                              {presented.headline}
                            </span>
                          </div>
                          <StatusBadge label={step.status} variant={stepStatusVariant(step.status)} />
                        </div>
                        <p className="text-xs text-slate-700 dark:text-slate-300 break-words">
                          {presented.detail}
                        </p>
                        {presented.evidence.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            {presented.evidence.map((kv, kvIdx) => (
                              <span
                                key={`dd-step-kv-${idx}-${kvIdx}`}
                                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-mono tabular-nums ${evidenceToneClass(kv.tone)}`}
                              >
                                <span className="opacity-75">{kv.label}:</span>
                                <span className="font-semibold">{kv.value}</span>
                              </span>
                            ))}
                          </div>
                        )}
                        {presented.commandOutput && (
                          <div className="space-y-1">
                            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                              Command / Verification Output
                            </div>
                            <pre className="p-3 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto max-h-64 overflow-y-auto whitespace-pre-wrap">
                              {presented.commandOutput}
                            </pre>
                          </div>
                        )}
                        {pretty && (
                          <pre className="p-3 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto max-h-64 overflow-y-auto">
                            {pretty}
                          </pre>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
};
