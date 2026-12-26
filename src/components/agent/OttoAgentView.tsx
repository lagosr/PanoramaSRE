import React, { useEffect, useMemo, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { SegmentedControl, StatusBadge, ToggleSwitch } from '@lagosr/panorama-ui-kit';
import {
  Activity,
  AlertOctagon,
  BrainCircuit,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Eye,
  KeyRound,
  Lock,
  MessageSquare,
  PackageCheck,
  PauseCircle,
  PlayCircle,
  Radar,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Square,
  Terminal,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  XCircle,
} from 'lucide-react';
import { BlastRadiusBadge } from '../ui/BlastRadiusBadge';
import { ConfirmDangerModal } from '../ui/ConfirmDangerModal';
import { CustomSelect } from '../ui/CustomSelect';
import { formatLocalDateTime, formatRelativeTime } from '../../lib/formatters';
import type {
  DiscoveredApp,
  OttoAutonomousOverviewDto,
  OttoContextSeed,
  OttoDefenseOverviewDto,
  OttoHandoffPacketRow,
  OttoL4Invariant,
  OttoLogDeltaProbeResult,
  OttoPolicyRow,
  OttoProposalRow,
  OttoRuntimePhase,
  OttoSoakSessionRow,
  OttoStatusDto,
  OttoTraceRunRow,
  OttoUpgradeRadarItemRow,
  OttoUpgradeRadarSnapshot,
  OttoWorkstationGuardrails,
  OttoWorkstationGuardrailsStatusDto,
  WorktreePruneSummary,
  WorktreeStagingResult,
} from '../../lib/types';
import { AskOttoPanel } from './AskOttoPanel';
import { OttoDefensePanel } from './OttoDefensePanel';
import { OttoSelfHealsPanel } from './OttoSelfHealsPanel';
import {
  OttoUpgradeRadarPanel,
  getOttoRadarCueAction,
  isHighImpactActionableRadarItem,
} from './OttoUpgradeRadarPanel';
import { OttoIcon } from './OttoAvatar';
import { OttoTraceInspectorDrawer } from './OttoTraceInspectorDrawer';
import { summarizeTraceListItem } from '../../lib/otto-trace-summary';

export type OttoSubView =
  | 'ask'
  | 'selfheals'
  | 'traces'
  | 'upgrades'
  | 'defense'
  | 'approvals'
  | 'policies';

export interface OttoNavState {
  tab: OttoSubView;
  nonce: number;
}

export interface OttoInspectTraceState {
  id: string | null;
  nonce: number;
}

export function consumeOttoInspectTrace(
  prev: OttoInspectTraceState
): OttoInspectTraceState {
  return prev.id ? { id: null, nonce: prev.nonce } : prev;
}

export function resolveOttoNavigationTransition(params: {
  currentActiveTab: string;
  requestedSubTab?: string;
  prevNav: OttoNavState;
  prevInspectTrace: OttoInspectTraceState;
}): { nextNav: OttoNavState; nextInspectTrace: OttoInspectTraceState } {
  const { currentActiveTab, requestedSubTab, prevNav, prevInspectTrace } = params;
  const validSubTab: OttoSubView | null =
    requestedSubTab === 'ask' ||
    requestedSubTab === 'selfheals' ||
    requestedSubTab === 'traces' ||
    requestedSubTab === 'upgrades' ||
    requestedSubTab === 'defense' ||
    requestedSubTab === 'approvals' ||
    requestedSubTab === 'policies'
      ? requestedSubTab
      : null;

  if (validSubTab) {
    return {
      nextNav: { tab: validSubTab, nonce: prevNav.nonce + 1 },
      nextInspectTrace:
        validSubTab === 'traces'
          ? prevInspectTrace
          : consumeOttoInspectTrace(prevInspectTrace),
    };
  }

  if (currentActiveTab !== 'agent') {
    return {
      nextNav: { tab: 'ask', nonce: prevNav.nonce + 1 },
      nextInspectTrace: consumeOttoInspectTrace(prevInspectTrace),
    };
  }

  return {
    nextNav: prevNav,
    nextInspectTrace: consumeOttoInspectTrace(prevInspectTrace),
  };
}

interface OttoAgentViewProps {
  apps: DiscoveredApp[];
  status: OttoStatusDto | null;
  policies: OttoPolicyRow[];
  l4Invariants: OttoL4Invariant[];
  traces: OttoTraceRunRow[];
  proposals: OttoProposalRow[];
  soaks?: OttoSoakSessionRow[];
  defenseOverview?: OttoDefenseOverviewDto | null;
  isLoadingDefense?: boolean;
  onRefreshDefense?: () => Promise<void>;
  autonomousOverview?: OttoAutonomousOverviewDto | null;
  isLoadingAutonomous?: boolean;
  onRefreshAutonomous?: () => Promise<void>;
  initialSubView?: OttoSubView;
  initialSubViewNonce?: number;
  pendingContextSeed?: OttoContextSeed | null;
  pendingContextNonce?: number;
  onConsumeContextSeed?: () => void;
  initialInspectTraceId?: string | null;
  initialInspectTraceNonce?: number;
  onConsumeInspectTrace?: () => void;
  onRefreshOtto: () => Promise<void>;
  onToggleKillSwitch: (active: boolean) => Promise<void>;
  onAbortStep: () => Promise<void>;
  onResetCircuitBreaker: () => Promise<void>;
  onUpdatePolicyMode: (actionId: string, mode: string) => Promise<void>;
  onDecideProposal: (proposalId: string, decision: string) => Promise<OttoProposalRow | void>;
  onCancelSoak?: (soakId: string) => Promise<void>;
  onEvaluateSteadyState?: () => Promise<string | void>;
  onQueueBuildKitPruneProposal?: () => Promise<void>;
  onQueueWshUpgradeProposal?: () => Promise<void>;
  onPostProposalExecuted?: (proposal: OttoProposalRow) => Promise<void> | void;
  onApplyBurnInPreset?: (preset: 'full_shadow' | 'hybrid_default') => Promise<void>;
  lastAutoBurnInSweepAt?: string | null;
  onNotify?: (message: string, type?: 'success' | 'error' | 'pending') => void;
  initialHandoffs?: OttoHandoffPacketRow[];
  onAskOtto?: (seed: OttoContextSeed) => void;
  onNavigateToSettings?: () => void;
  onNavigateToGuardrailsSettings?: () => void;
}

const FSM_STEPS: Array<{ key: OttoRuntimePhase; label: string }> = [
  { key: 'SENSING', label: 'Sense' },
  { key: 'STAGE0_EVAL', label: 'Stage-0' },
  { key: 'THINKING', label: 'Think' },
  { key: 'STAGING', label: 'Policy' },
  { key: 'ACTING', label: 'Act' },
  { key: 'VERIFYING', label: 'Verify' },
];

const MODE_LABELS: Record<string, string> = {
  OBSERVE: 'L0 Observe Only',
  SHADOW: 'L1 Shadow (Dry-Run)',
  L3_APPROVAL: 'L3 Desktop Approval',
  L2_AUTO: 'L2 Auto (Full Autonomous)',
};

function allowedOptionsForPolicy(maxAllowedMode: string): Array<{ value: string; label: string }> {
  const rank = (m: string) =>
    m === 'OBSERVE' ? 0 : m === 'SHADOW' ? 1 : m === 'L3_APPROVAL' ? 2 : m === 'L2_AUTO' ? 3 : 0;
  const maxRank = rank(maxAllowedMode);
  return ['OBSERVE', 'SHADOW', 'L3_APPROVAL', 'L2_AUTO']
    .filter((m) => rank(m) <= maxRank)
    .map((m) => ({ value: m, label: MODE_LABELS[m] || m }));
}

function safeParseStringArray(raw?: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

function safeParseSamples(raw?: string | null): Array<{ timestamp: string; healthy: boolean; detail: string }> {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export const OttoAgentView: React.FC<OttoAgentViewProps> = ({
  apps,
  status,
  policies,
  l4Invariants,
  traces,
  proposals,
  soaks = [],
  defenseOverview = null,
  isLoadingDefense = false,
  onRefreshDefense,
  autonomousOverview = null,
  isLoadingAutonomous = false,
  onRefreshAutonomous,
  initialSubView = 'ask',
  initialSubViewNonce = 0,
  pendingContextSeed = null,
  pendingContextNonce = 0,
  onConsumeContextSeed,
  initialInspectTraceId = null,
  initialInspectTraceNonce = 0,
  onConsumeInspectTrace,
  onRefreshOtto,
  onToggleKillSwitch,
  onAbortStep,
  onResetCircuitBreaker,
  onUpdatePolicyMode,
  onDecideProposal,
  onCancelSoak,
  onEvaluateSteadyState,
  onQueueBuildKitPruneProposal,
  onQueueWshUpgradeProposal,
  onPostProposalExecuted,
  onApplyBurnInPreset,
  lastAutoBurnInSweepAt = null,
  onNotify,
  initialHandoffs = [],
  onAskOtto,
  onNavigateToSettings,
  onNavigateToGuardrailsSettings,
}) => {
  const [subView, setSubView] = useState<OttoSubView>(initialSubView);
  const [inspectedTraceId, setInspectedTraceId] = useState<string | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [probeFeedback, setProbeFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [isProbing, setIsProbing] = useState(false);
  const [isEvaluatingSteady, setIsEvaluatingSteady] = useState(false);
  const [isStagingPrune, setIsStagingPrune] = useState(false);
  const [isStagingWshUpgrade, setIsStagingWshUpgrade] = useState(false);
  const [isApplyingPreset, setIsApplyingPreset] = useState(false);
  const [elapsedSecs, setElapsedSecs] = useState<number>(0);
  const [approvalDomainFilter, setApprovalDomainFilter] = useState<string>('ALL');
  const [approvalStatusFilter, setApprovalStatusFilter] = useState<'all_open' | 'active' | 'shadow'>('all_open');
  const [showAddressedProposalsZippy, setShowAddressedProposalsZippy] = useState(false);
  const [expandedProposalIds, setExpandedProposalIds] = useState<Record<string, boolean>>({});
  const [confirmApproveProposal, setConfirmApproveProposal] = useState<OttoProposalRow | null>(null);
  const [confirmCueRadarItem, setConfirmCueRadarItem] = useState<OttoUpgradeRadarItemRow | null>(null);
  const [isExecutingProposalId, setIsExecutingProposalId] = useState<string | null>(null);
  const [cueingRadarItemId, setCueingRadarItemId] = useState<string | null>(null);
  const [radarSnapshot, setRadarSnapshot] = useState<OttoUpgradeRadarSnapshot | null>(null);
  const [isLoadingRadar, setIsLoadingRadar] = useState(false);
  const [isScanningRadar, setIsScanningRadar] = useState(false);
  const [stagingRadarItemId, setStagingRadarItemId] = useState<string | null>(null);
  const [lastStagingResult, setLastStagingResult] = useState<WorktreeStagingResult | null>(null);
  const [sendingHandoffProposalId, setSendingHandoffProposalId] = useState<string | null>(null);
  const [sendingRadarHandoffId, setSendingRadarHandoffId] = useState<string | null>(null);
  const [openHandoffs, setOpenHandoffs] = useState<OttoHandoffPacketRow[]>(initialHandoffs);
  const [copiedHandoffId, setCopiedHandoffId] = useState<string | null>(null);
  const [isClearingHandoffs, setIsClearingHandoffs] = useState(false);
  const [wshGuardrails, setWshGuardrails] = useState<OttoWorkstationGuardrails>({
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
    autoStageNpmPatches: false,
  });
  const [isSavingWshGuardrail, setIsSavingWshGuardrail] = useState(false);

  const loadWshGuardrails = async () => {
    try {
      const dto = await invoke<OttoWorkstationGuardrailsStatusDto>('get_otto_workstation_guardrails');
      if (dto?.guardrails) {
        setWshGuardrails(dto.guardrails);
      }
    } catch {
      // Non-fatal in headless/test environments
    }
  };

  const handleSaveWshGuardrailPatch = async (patch: Partial<OttoWorkstationGuardrails>) => {
    const next = { ...wshGuardrails, ...patch };
    setWshGuardrails(next);
    setIsSavingWshGuardrail(true);
    setPolicyError(null);
    try {
      const saved = await invoke<OttoWorkstationGuardrailsStatusDto>('save_otto_workstation_guardrails', {
        guardrails: next,
      });
      if (saved?.guardrails) {
        setWshGuardrails(saved.guardrails);
      }
      if ('autoStageNpmPatches' in patch) {
        void onRefreshOtto();
      }
      setProbeFeedback({
        ok: true,
        text: next.wshMaintenanceWindowEnabled
          ? `Saved WSH Autonomous Guardrails (window ${String(next.wshMaintenanceStartHour).padStart(2, '0')}:00–${String(next.wshMaintenanceEndHour).padStart(2, '0')}:00, high-risk escalate=${next.wshEscalateHighRiskApt ? 'ON' : 'OFF'}, auto-stage npm patches=${next.autoStageNpmPatches ? 'ON' : 'OFF'}).`
          : `Saved WSH Autonomous Guardrails (24/7 All-Hours enabled, high-risk escalate=${next.wshEscalateHighRiskApt ? 'ON' : 'OFF'}, auto-stage npm patches=${next.autoStageNpmPatches ? 'ON' : 'OFF'}).`,
      });
    } catch (err) {
      setPolicyError(String(err));
    } finally {
      setIsSavingWshGuardrail(false);
    }
  };

  const loadOpenHandoffs = async () => {
    try {
      const list = await invoke<OttoHandoffPacketRow[]>('get_otto_handoff_packets', {
        status: 'OPEN',
        limit: 25,
      });
      if (Array.isArray(list)) {
        setOpenHandoffs(list);
      }
    } catch {
      // Non-fatal in headless/test environments
    }
  };

  const loadUpgradeRadar = async () => {
    setIsLoadingRadar(true);
    try {
      const snap = await invoke<OttoUpgradeRadarSnapshot>('get_otto_upgrade_radar');
      setRadarSnapshot(snap);
    } catch {
      // Non-fatal in test/headless mode
    } finally {
      setIsLoadingRadar(false);
    }
  };

  useEffect(() => {
    void loadUpgradeRadar();
    void loadOpenHandoffs();
    void loadWshGuardrails();
  }, [lastAutoBurnInSweepAt]);

  const handleRunUpgradeRadarScan = async (includeWshApt: boolean) => {
    setIsScanningRadar(true);
    setProbeFeedback(null);
    try {
      const snap = await invoke<OttoUpgradeRadarSnapshot>('run_otto_upgrade_radar_scan', {
        includeWshApt,
      });
      setRadarSnapshot(snap);
      setProbeFeedback({
        ok: true,
        text: `Upgrade Radar completed: ${snap.summary.totalOpen} open finding(s) (${snap.summary.stageablePatches} stageable, ${snap.summary.reportOnlyMinorMajor} report-only).`,
      });
      await onRefreshOtto();
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Upgrade Radar scan failed: ${String(err)}` });
    } finally {
      setIsScanningRadar(false);
    }
  };

  const handleStageRadarItem = async (item: OttoUpgradeRadarItemRow) => {
    setStagingRadarItemId(item.id);
    setProbeFeedback(null);
    try {
      const res = await invoke<WorktreeStagingResult>('stage_otto_upgrade_worktree', {
        input: {
          appSlug: item.assetSlug,
          radarItemId: item.id,
          packageName: item.packageName,
          currentVersion: item.currentVersion ?? null,
          targetVersion: item.targetVersion ?? null,
          skipVerifyLocal: false,
        },
      });
      setLastStagingResult(res);
      setProbeFeedback({
        ok: res.status === 'VERIFIED_PROPOSAL_QUEUED' || res.status === 'NO_CHANGES',
        text: res.summary,
      });
      await Promise.all([loadUpgradeRadar(), onRefreshOtto()]);
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Worktree staging error: ${String(err)}` });
    } finally {
      setStagingRadarItemId(null);
    }
  };

  const handleSnoozeRadarItem = async (itemId: string, days: number) => {
    try {
      await invoke('snooze_otto_upgrade_radar_item', { itemId, days });
      await loadUpgradeRadar();
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Failed to snooze radar item: ${String(err)}` });
    }
  };

  const handlePruneWorktrees = async () => {
    try {
      const res = await invoke<WorktreePruneSummary>('prune_otto_worktrees_now', { forceAll: false });
      setProbeFeedback({
        ok: true,
        text: `Pruned ${res.removedCount} stale worktree(s), reclaimed ${res.reclaimedMb.toFixed(1)} MB (${res.remainingCount} remaining).`,
      });
      await loadUpgradeRadar();
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Worktree prune failed: ${String(err)}` });
    }
  };

  const buildAntigravitySlashPrompt = (pkt: Pick<OttoHandoffPacketRow, 'id' | 'appSlug'>) =>
    `/otto-handoff ${pkt.id}`;

  const copyTextToClipboard = async (text: string): Promise<boolean> => {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {
      // Fallback below
    }
    return false;
  };

  const handleCopyHandoffCommand = async (pkt: OttoHandoffPacketRow) => {
    const promptCmd = buildAntigravitySlashPrompt(pkt);
    const copied = await copyTextToClipboard(promptCmd);
    setCopiedHandoffId(pkt.id);
    setTimeout(() => {
      setCopiedHandoffId((cur) => (cur === pkt.id ? null : cur));
    }, 3200);
    const msg = copied
      ? `Copied "${promptCmd}" — paste into any Antigravity conversation to pull full inbound context via sre_agent_handoffs.`
      : `Ready in Antigravity MCP: run "${promptCmd}" inside Antigravity to pull this handoff.`;
    setProbeFeedback({ ok: true, text: msg });
    onNotify?.(msg, 'success');
  };

  const handleSendProposalToAntigravityMcp = async (p: OttoProposalRow) => {
    setSendingHandoffProposalId(p.id);
    try {
      const pkt = await invoke<OttoHandoffPacketRow>('create_otto_handoff_from_proposal', {
        proposalId: p.id,
        traceRunId: p.traceRunId ?? null,
        appSlug: p.assetSlug,
        category: p.classification || p.domain,
        summary: `${p.title}: ${p.rcaSummary}`,
      });
      setOpenHandoffs((prev) => {
        const withoutDup = prev.filter((h) => h.id !== pkt.id && h.proposalId !== p.id);
        return [pkt, ...withoutDup];
      });
      const promptCmd = buildAntigravitySlashPrompt(pkt);
      const copied = await copyTextToClipboard(promptCmd);
      setCopiedHandoffId(pkt.id);
      setTimeout(() => {
        setCopiedHandoffId((cur) => (cur === pkt.id ? null : cur));
      }, 3500);
      const msg = copied
        ? `Queued in Antigravity MCP (${pkt.id}) & copied "${promptCmd}" — paste into Antigravity to start working with full inbound context.`
        : `Queued in Antigravity MCP (${pkt.id}) — run "${promptCmd}" in Antigravity to pull this handoff.`;
      setProbeFeedback({ ok: true, text: msg });
      onNotify?.(msg, 'success');
      await onRefreshOtto();
    } catch (err) {
      const errMsg = `Failed to publish MCP handoff: ${String(err)}`;
      setProbeFeedback({ ok: false, text: errMsg });
      onNotify?.(errMsg, 'error');
    } finally {
      setSendingHandoffProposalId(null);
    }
  };

  const handleSendRadarItemToAntigravityMcp = async (item: OttoUpgradeRadarItemRow) => {
    setSendingRadarHandoffId(item.id);
    try {
      const pkt = await invoke<OttoHandoffPacketRow>('create_otto_handoff_from_proposal', {
        proposalId: item.id,
        traceRunId: radarSnapshot?.traceRunId ?? null,
        appSlug: item.assetSlug,
        category: item.category,
        summary: `${item.assetName} · ${item.packageName} (${item.currentVersion ?? '?'} -> ${item.targetVersion ?? 'latest'}): ${item.advisorySummary}`,
      });
      setOpenHandoffs((prev) => {
        const withoutDup = prev.filter((h) => h.id !== pkt.id && h.proposalId !== item.id);
        return [pkt, ...withoutDup];
      });
      const promptCmd = buildAntigravitySlashPrompt(pkt);
      const copied = await copyTextToClipboard(promptCmd);
      setCopiedHandoffId(pkt.id);
      setTimeout(() => {
        setCopiedHandoffId((cur) => (cur === pkt.id ? null : cur));
      }, 3500);
      const msg = copied
        ? `Queued ${item.packageName} in Antigravity MCP (${pkt.id}) & copied "${promptCmd}" — paste into Antigravity to handle this upgrade.`
        : `Queued ${item.packageName} in Antigravity MCP (${pkt.id}) — run "${promptCmd}" in Antigravity.`;
      setProbeFeedback({ ok: true, text: msg });
      onNotify?.(msg, 'success');
      await onRefreshOtto();
    } catch (err) {
      const errMsg = `Failed to publish Radar MCP handoff: ${String(err)}`;
      setProbeFeedback({ ok: false, text: errMsg });
      onNotify?.(errMsg, 'error');
    } finally {
      setSendingRadarHandoffId(null);
    }
  };

  const handleResolveHandoff = async (id: string) => {
    try {
      await invoke('resolve_otto_handoff_packet', { id, status: 'RESOLVED' });
      setOpenHandoffs((prev) => prev.filter((h) => h.id !== id));
      onNotify?.(`Resolved Antigravity MCP handoff ${id}.`, 'success');
    } catch (err) {
      onNotify?.(`Failed resolving handoff: ${String(err)}`, 'error');
    }
  };

  const handleClearAllOpenHandoffs = async () => {
    setIsClearingHandoffs(true);
    try {
      const count = await invoke<number>('clear_open_otto_handoff_packets');
      setOpenHandoffs([]);
      onNotify?.(`Cleared ${count} open Antigravity MCP handoff packet(s).`, 'success');
    } catch (err) {
      onNotify?.(`Failed clearing open handoffs: ${String(err)}`, 'error');
    } finally {
      setIsClearingHandoffs(false);
    }
  };

  useEffect(() => {
    if (initialSubViewNonce > 0) {
      setSubView(initialSubView);
    }
  }, [initialSubView, initialSubViewNonce]);

  useEffect(() => {
    if (pendingContextSeed && pendingContextNonce > 0) {
      setSubView('ask');
      setInspectedTraceId(null);
    }
  }, [pendingContextSeed, pendingContextNonce]);

  useEffect(() => {
    if (initialInspectTraceId && initialInspectTraceNonce > 0) {
      setInspectedTraceId(initialInspectTraceId);
      onConsumeInspectTrace?.();
    }
  }, [initialInspectTraceId, initialInspectTraceNonce, onConsumeInspectTrace]);

  const lifecycle = status?.lifecycle;
  const runtimeState: OttoRuntimePhase = lifecycle?.state ?? 'IDLE';
  const isKillSwitchActive = Boolean(lifecycle?.killSwitchActive);
  const isCircuitTripped = lifecycle?.circuitBreakerState === 'TRIPPED';

  useEffect(() => {
    if (!lifecycle?.startedAt) {
      setElapsedSecs(0);
      return;
    }
    const startMs = Date.parse(lifecycle.startedAt);
    if (!Number.isFinite(startMs)) return;
    const tick = () => setElapsedSecs(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [lifecycle?.startedAt]);

  const pendingApprovals = useMemo(
    () => proposals.filter((p) => p.status === 'PENDING_APPROVAL'),
    [proposals]
  );

  const shadowProposals = useMemo(
    () => proposals.filter((p) => p.status === 'SHADOW_LOGGED'),
    [proposals]
  );

  const activeSoaks = useMemo(
    () => soaks.filter((s) => s.status === 'SOAKING'),
    [soaks]
  );

  const activeWshUpgradeProposal = useMemo(
    () =>
      proposals.find(
        (p) =>
          p.actionId === 'wsh_apt_dist_upgrade' &&
          p.assetSlug.toLowerCase() === 'wsh' &&
          (p.status === 'PENDING_APPROVAL' || p.status === 'SHADOW_LOGGED')
      ) ?? null,
    [proposals]
  );

  const burnInMetrics = useMemo(() => {
    const operational = policies.filter((p) => p.actionId !== 'create_bug_handoff');
    const shadowCount = operational.filter((p) => p.mode === 'SHADOW').length;
    const l3Count = operational.filter((p) => p.mode === 'L3_APPROVAL').length;
    const l2Count = operational.filter((p) => p.mode === 'L2_AUTO').length;
    const totalShadowRuns = policies.reduce((acc, p) => acc + (p.shadowRunsCount || 0), 0);
    const totalShadowAgreed = policies.reduce((acc, p) => acc + (p.shadowAgreedCount || 0), 0);
    const agreementPct =
      totalShadowRuns > 0 ? Math.round((totalShadowAgreed / totalShadowRuns) * 100) : null;
    const isFullShadow = operational.length > 0 && shadowCount === operational.length;
    const isHybridDefault = !isFullShadow && l2Count === 0 && (shadowCount > 0 || l3Count > 0);
    const postureLabel = isKillSwitchActive
      ? 'PAUSED (KILL-SWITCH)'
      : isFullShadow
      ? '100% SHADOW BURN-IN'
      : l2Count > 0
      ? `AUTONOMOUS (${l2Count} L2 AUTO)`
      : 'HYBRID BURN-IN (SHADOW + L3)';
    return {
      operationalCount: operational.length,
      shadowCount,
      l3Count,
      l2Count,
      totalShadowRuns,
      totalShadowAgreed,
      agreementPct,
      isFullShadow,
      isHybridDefault,
      postureLabel,
    };
  }, [policies, isKillSwitchActive]);

  const radarActionableCount = useMemo(() => {
    if (!radarSnapshot) return 0;
    if (typeof radarSnapshot.summary.actionableHighImpact === 'number') {
      return radarSnapshot.summary.actionableHighImpact;
    }
    return radarSnapshot.items.filter(
      (i) => i.status === 'OPEN' && isHighImpactActionableRadarItem(i)
    ).length;
  }, [radarSnapshot]);

  const filteredProposals = useMemo(() => {
    const filtered = proposals.filter((p) => {
      const domainMatch = approvalDomainFilter === 'ALL' || p.domain === approvalDomainFilter;
      if (!domainMatch) return false;
      if (approvalStatusFilter === 'all_open') {
        return p.status === 'PENDING_APPROVAL' || p.status === 'SHADOW_LOGGED';
      }
      if (approvalStatusFilter === 'active') return p.status === 'PENDING_APPROVAL';
      return p.status === 'SHADOW_LOGGED';
    });
    if (approvalStatusFilter === 'all_open') {
      return [...filtered].sort((a, b) => {
        if (a.status === b.status) return 0;
        return a.status === 'PENDING_APPROVAL' ? -1 : 1;
      });
    }
    return filtered;
  }, [proposals, approvalDomainFilter, approvalStatusFilter]);

  const addressedProposals = useMemo(() => {
    return proposals.filter((p) => {
      const domainMatch = approvalDomainFilter === 'ALL' || p.domain === approvalDomainFilter;
      if (!domainMatch) return false;
      return p.status !== 'PENDING_APPROVAL' && p.status !== 'SHADOW_LOGGED';
    });
  }, [proposals, approvalDomainFilter]);

  const handleQueueWshUpgrade = async () => {
    if (!onQueueWshUpgradeProposal || isStagingWshUpgrade) return;
    setIsStagingWshUpgrade(true);
    setProbeFeedback(null);
    try {
      await onQueueWshUpgradeProposal();
      setApprovalStatusFilter('all_open');
      setApprovalDomainFilter('ALL');
      setSubView('approvals');
      setProbeFeedback({
        ok: true,
        text: 'Staged DietPi / WSH APT upgrade proposal into Otto Approval Queue.',
      });
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Could not stage WSH upgrade: ${String(err)}` });
    } finally {
      setIsStagingWshUpgrade(false);
    }
  };

  const handleApplyBurnInPreset = async (preset: 'full_shadow' | 'hybrid_default') => {
    if (!onApplyBurnInPreset || isApplyingPreset) return;
    setIsApplyingPreset(true);
    setPolicyError(null);
    setProbeFeedback(null);
    try {
      await onApplyBurnInPreset(preset);
      setProbeFeedback({
        ok: true,
        text:
          preset === 'full_shadow'
            ? 'Switched Otto to 100% Shadow Burn-In Mode — all operational rules now log dry-run proposals with zero live mutations.'
            : 'Restored Hybrid Burn-In Default — Shadow dry-runs for heals/defense and L3 Desktop Approval for upgrades & restarts.',
      });
    } catch (err) {
      setPolicyError(String(err));
    } finally {
      setIsApplyingPreset(false);
    }
  };

  const handleRunSteadyStateSweep = async () => {
    if (!onEvaluateSteadyState) return;
    setIsEvaluatingSteady(true);
    setProbeFeedback(null);
    try {
      const msg = await onEvaluateSteadyState();
      setProbeFeedback({
        ok: true,
        text: typeof msg === 'string' && msg ? msg : 'Steady-state fleet & hygiene sweep completed.',
      });
    } catch (err) {
      setProbeFeedback({ ok: false, text: String(err) });
    } finally {
      setIsEvaluatingSteady(false);
    }
  };

  const handleStageBuildKitPrune = async () => {
    if (!onQueueBuildKitPruneProposal || isStagingPrune) return;
    setIsStagingPrune(true);
    setProbeFeedback(null);
    try {
      await onQueueBuildKitPruneProposal();
      setApprovalStatusFilter('active');
      setApprovalDomainFilter('ALL');
      setProbeFeedback({
        ok: true,
        text: 'Staged Local BuildKit Cache Prune (>72h) into Pending L3 Approvals.',
      });
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Could not stage proposal: ${String(err)}` });
    } finally {
      setIsStagingPrune(false);
    }
  };

  const handleConfirmExecuteProposal = async (proposal: OttoProposalRow) => {
    setConfirmApproveProposal(null);
    setIsExecutingProposalId(proposal.id);
    setProbeFeedback(null);
    const isShadow = proposal.status === 'SHADOW_LOGGED';
    try {
      const updated = await onDecideProposal(
        proposal.id,
        isShadow ? 'SHADOW_AGREE_AND_RUN' : 'APPROVE'
      );
      if (updated && (updated.status === 'FAILED' || updated.status === 'BLOCKED')) {
        let detail = `Action '${proposal.actionId}' ended with status ${updated.status}.`;
        if (updated.verificationResultJson) {
          try {
            const parsed = JSON.parse(updated.verificationResultJson) as {
              verifyDetail?: string;
              reason?: string;
            };
            if (parsed.reason || parsed.verifyDetail) {
              detail = parsed.reason || parsed.verifyDetail || detail;
            }
          } catch {
            // keep default detail
          }
        }
        setProbeFeedback({ ok: false, text: detail });
      } else {
        setProbeFeedback({
          ok: true,
          text: isShadow
            ? `Recorded +1 Shadow agreement and executed & verified '${proposal.actionId}' on '${proposal.assetSlug}'.`
            : `Executed & verified '${proposal.actionId}' on '${proposal.assetSlug}'.`,
        });
      }
    } catch (err) {
      setProbeFeedback({ ok: false, text: `Execution failed: ${String(err)}` });
    } finally {
      setIsExecutingProposalId(null);
    }
  };

  const handleConfirmCueRadarItem = async (item: OttoUpgradeRadarItemRow) => {
    setConfirmCueRadarItem(null);
    setCueingRadarItemId(item.id);
    setProbeFeedback(null);
    try {
      const updated = await invoke<OttoProposalRow>('cue_otto_upgrade_radar_item', {
        radarItemId: item.id,
      });
      const ok = updated.status !== 'FAILED' && updated.status !== 'BLOCKED';
      let detail = ok
        ? `Otto handled '${item.packageName}' via '${updated.actionId}' (${updated.status}).`
        : `Otto execution for '${item.packageName}' ended with status ${updated.status}.`;
      if (updated.verificationResultJson) {
        try {
          const parsed = JSON.parse(updated.verificationResultJson) as {
            verifyDetail?: string;
            execDetail?: string;
            reason?: string;
          };
          if (parsed.reason || parsed.verifyDetail || parsed.execDetail) {
            detail = parsed.reason || parsed.verifyDetail || parsed.execDetail || detail;
          }
        } catch {
          // keep default detail
        }
      }
      setProbeFeedback({ ok, text: detail });
      onNotify?.(detail, ok ? 'success' : 'error');
      await Promise.all([loadUpgradeRadar(), onRefreshOtto()]);
      await onPostProposalExecuted?.(updated);
    } catch (err) {
      const errMsg = `Otto could not execute '${item.packageName}': ${String(err)}`;
      setProbeFeedback({ ok: false, text: errMsg });
      onNotify?.(errMsg, 'error');
    } finally {
      setCueingRadarItemId(null);
    }
  };

  const handleRunLogDeltaProbe = async () => {
    setIsProbing(true);
    setProbeFeedback(null);
    try {
      const res = await invoke<OttoLogDeltaProbeResult>('run_otto_log_delta_probe');
      setProbeFeedback({ ok: res.ok, text: res.detail });
      await onRefreshOtto();
    } catch (err) {
      setProbeFeedback({ ok: false, text: String(err) });
    } finally {
      setIsProbing(false);
    }
  };

  const handlePolicyModeChange = async (actionId: string, nextMode: string) => {
    setPolicyError(null);
    try {
      await onUpdatePolicyMode(actionId, nextMode);
      if (nextMode === 'L2_AUTO') {
        setProbeFeedback({
          ok: true,
          text: `Set '${actionId}' to L2 Auto (Full Autonomous). Eligible items will execute automatically on the next sweep (or click "Sweep Health & Hygiene" to run now).`,
        });
      }
    } catch (err) {
      setPolicyError(String(err));
    }
  };

  return (
    <div className="p-6 max-w-[1920px] mx-auto w-full min-w-0 space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <OttoIcon className="w-10 h-10" state={runtimeState} />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100 tracking-tight truncate">
                Otto AI SRE
              </h1>
              <StatusBadge
                label={lifecycle?.phaseLabel || 'Otto: Idle · Shadow'}
                variant={
                  isKillSwitchActive || isCircuitTripped
                    ? 'danger'
                    : runtimeState === 'THINKING' ||
                      runtimeState === 'SENSING' ||
                      runtimeState === 'STAGE0_EVAL'
                    ? 'info'
                    : pendingApprovals.length > 0
                    ? 'warning'
                    : 'success'
                }
              />
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Semi-Autonomous AI SRE Control Plane — Conversational Investigation, Verbose Deep-Thinking Traces &amp; Compiled Policy-as-Code Guardrails
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {lifecycle?.canAbort && (
            <button
              type="button"
              onClick={() => void onAbortStep()}
              className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
            >
              <Square className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400" />
              <span>Abort Active Step</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => void onToggleKillSwitch(!isKillSwitchActive)}
            className={`${
              isKillSwitchActive ? 'btn-primary' : 'btn-danger'
            } text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0`}
          >
            {isKillSwitchActive ? (
              <>
                <PlayCircle className="w-3.5 h-3.5" />
                <span>Resume Otto</span>
              </>
            ) : (
              <>
                <PauseCircle className="w-3.5 h-3.5" />
                <span>Global Kill-Switch</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => void onRefreshOtto()}
            className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Persistent Live State & Safety Telemetry Strip */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* 6-Stage FSM Stepper */}
          <div className="flex flex-wrap items-center gap-1.5">
            {FSM_STEPS.map((step) => {
              const isCurrent = runtimeState === step.key;
              return (
                <span
                  key={step.key}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold border transition-colors ${
                    isCurrent
                      ? 'bg-[var(--color-brand-subtle)] text-[var(--color-brand-text)] border-[var(--color-brand-ring)] animate-pulse'
                      : 'bg-slate-50 dark:bg-slate-950 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                  }`}
                >
                  {step.label}
                </span>
              );
            })}
            {elapsedSecs > 0 && (
              <span className="ml-1 text-[11px] font-mono font-bold tabular-nums text-[var(--color-accent-text)]">
                {elapsedSecs}s
              </span>
            )}
          </div>

          {/* Live Budgets & Suricata Gatekeeper Status */}
          <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-400">
            <span>
              AI Today:{' '}
              <strong className="text-slate-900 dark:text-slate-100">
                T1 {lifecycle?.dailyT1Calls ?? 0} · T2 {lifecycle?.dailyT2Calls ?? 0}/
                {status?.dailyT2Cap ?? 6}
              </strong>
            </span>
            <span>
              Suricata SSH:{' '}
              <strong className="text-emerald-700 dark:text-emerald-400">
                {status?.suricata.usedLast120s ?? 0}/{status?.suricata.maxPer120s ?? 2} SYNs (120s)
              </strong>
            </span>
            <span>
              Breaker:{' '}
              <strong
                className={
                  isCircuitTripped
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-emerald-700 dark:text-emerald-400'
                }
              >
                {lifecycle?.circuitBreakerState || 'CLOSED'}
              </strong>
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <StatusBadge
              label={burnInMetrics.postureLabel}
              variant={
                isKillSwitchActive
                  ? 'danger'
                  : burnInMetrics.isFullShadow
                  ? 'info'
                  : burnInMetrics.l2Count > 0
                  ? 'success'
                  : 'warning'
              }
            />
            <span
              data-testid="otto-burn-in-telemetry"
              className="text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums"
            >
              Auto-Sweep: 5m WSH/Edge · 60m Radar
              {lastAutoBurnInSweepAt ? ` · Last auto: ${formatRelativeTime(lastAutoBurnInSweepAt)}` : ''}
              {burnInMetrics.totalShadowRuns > 0
                ? ` · Shadow Score: ${burnInMetrics.totalShadowAgreed}/${burnInMetrics.totalShadowRuns} (${burnInMetrics.agreementPct}%)`
                : ` · Shadow Rules: ${burnInMetrics.shadowCount}/${burnInMetrics.operationalCount}`}
            </span>
          </div>
          {onApplyBurnInPreset && !burnInMetrics.isFullShadow && (
            <button
              type="button"
              disabled={isApplyingPreset}
              onClick={() => void handleApplyBurnInPreset('full_shadow')}
              className="btn-ghost text-[11px] py-0.5 px-2 whitespace-nowrap flex-shrink-0"
              title="Switch all operational policies to L1 Shadow Burn-In (zero live mutations)"
            >
              {isApplyingPreset ? 'Applying...' : 'Switch to 100% Shadow Burn-In'}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
          <span className="text-slate-600 dark:text-slate-300">
            <strong className="text-slate-900 dark:text-slate-100">Current Status:</strong>{' '}
            {lifecycle?.summary || 'Standing watch in Shadow / Observe mode'}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            {lifecycle?.traceRunId && (
              <button
                type="button"
                onClick={() => setInspectedTraceId(lifecycle.traceRunId!)}
                className="btn-ghost text-xs py-1 px-2.5 flex items-center gap-1 whitespace-nowrap flex-shrink-0"
              >
                <Eye className="w-3.5 h-3.5" />
                <span>Inspect Latest Trace</span>
              </button>
            )}
            {onEvaluateSteadyState && (
              <button
                type="button"
                disabled={isEvaluatingSteady}
                onClick={() => void handleRunSteadyStateSweep()}
                className="btn-tonal text-xs py-1 px-2.5 flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                title="Evaluate fleet health, BuildKit cache threshold (>=20 GB / >=100 GB), and SSL expiry (<21d) under active policy"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>{isEvaluatingSteady ? 'Evaluating...' : 'Sweep Health & Hygiene'}</span>
              </button>
            )}
            <button
              type="button"
              disabled={isProbing}
              onClick={() => void handleRunLogDeltaProbe()}
              className="btn-secondary text-xs py-1 px-2.5 flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              title="Run single-SYN read-only log delta probe via sre-agent-wsh forced-command key"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>{isProbing ? 'Probing WSH...' : 'Run Log Delta Probe'}</span>
            </button>
          </div>
        </div>

        {probeFeedback && (
          <div
            className={`text-xs font-mono px-3 py-2 rounded-xl border ${
              probeFeedback.ok
                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                : 'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/30'
            }`}
          >
            {probeFeedback.text}
          </div>
        )}
      </div>

      {/* Sub-View Switcher (Single-Row Flat IA v2.0 Standard) */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedControl<OttoSubView>
          activeVariant="brand"
          size="md"
          value={subView}
          onChange={setSubView}
          options={[
            {
              value: 'ask',
              label: 'Ask Otto',
              icon: <MessageSquare className="w-3.5 h-3.5" />,
            },
            {
              value: 'selfheals',
              label: `Self-Heals & Triage (${autonomousOverview?.summary.totalAutonomousCount ?? 0})`,
              icon: <ShieldCheck className="w-3.5 h-3.5" />,
            },
            {
              value: 'traces',
              label: `Traces & Activity (${traces.length})`,
              icon: <Activity className="w-3.5 h-3.5" />,
            },
            {
              value: 'upgrades',
              label: `Upgrade Radar (${radarActionableCount})`,
              icon: <PackageCheck className="w-3.5 h-3.5" />,
            },
            {
              value: 'defense',
              label: `Defense Plans & Leases (${defenseOverview?.activeLeases.length ?? 0})`,
              icon: <Radar className="w-3.5 h-3.5" />,
            },
            {
              value: 'approvals',
              label:
                shadowProposals.length > 0
                  ? `Approval Queue (${pendingApprovals.length} + ${shadowProposals.length} Shadow)`
                  : `Approval Queue (${pendingApprovals.length})`,
              icon: <ShieldAlert className="w-3.5 h-3.5" />,
            },
            {
              value: 'policies',
              label: 'Policy Matrix & Guardrails',
              icon: <Sliders className="w-3.5 h-3.5" />,
            },
          ]}
        />
      </div>

      {/* Sub-View 1: Ask Otto Free-Form Conversational SRE */}
      {subView === 'ask' && (
        <AskOttoPanel
          apps={apps}
          runtimeState={runtimeState}
          geminiConfigured={Boolean(status?.geminiConfigured)}
          pendingContextSeed={pendingContextSeed}
          pendingContextNonce={pendingContextNonce}
          onConsumeContextSeed={onConsumeContextSeed}
          proposals={proposals}
          onRefreshOtto={onRefreshOtto}
          onInspectTrace={(id) => setInspectedTraceId(id)}
          onDecideProposal={onDecideProposal}
          onAbortStep={onAbortStep}
          onNavigateToSettings={onNavigateToSettings}
        />
      )}

      {/* Sub-View 1B: Autonomous Self-Heals & Pre-Elevation Triage Dashboard */}
      {subView === 'selfheals' && (
        <OttoSelfHealsPanel
          overview={autonomousOverview}
          isLoading={isLoadingAutonomous}
          onRefresh={onRefreshAutonomous ?? onRefreshOtto}
          onInspectTrace={(id) => setInspectedTraceId(id)}
          onAskOtto={onAskOtto}
        />
      )}

      {/* Sub-View 2: Full-Stack Upgrade Radar & Isolated Worktree Staging */}
      {subView === 'upgrades' && (
        <OttoUpgradeRadarPanel
          snapshot={radarSnapshot}
          loading={isLoadingRadar}
          scanning={isScanningRadar}
          stagingItemId={stagingRadarItemId}
          cueingRadarItemId={cueingRadarItemId}
          killSwitchActive={Boolean(status?.agentState.killSwitchActive)}
          lastStagingResult={lastStagingResult}
          wshUpgradeProposal={activeWshUpgradeProposal}
          proposals={proposals}
          queuedHandoffs={openHandoffs}
          sendingRadarHandoffId={sendingRadarHandoffId}
          copiedHandoffId={copiedHandoffId}
          policies={policies}
          circuitBreakerTripped={status?.agentState.circuitBreakerState === 'TRIPPED'}
          onQueueWshUpgrade={onQueueWshUpgradeProposal ? () => void handleQueueWshUpgrade() : undefined}
          onCueRadarItem={(item) => setConfirmCueRadarItem(item)}
          onCueProposal={(prop) => setConfirmApproveProposal(prop)}
          onSendRadarItemToMcp={(item) => void handleSendRadarItemToAntigravityMcp(item)}
          onCopyHandoffCommand={(pkt) => void handleCopyHandoffCommand(pkt)}
          onRunScan={(includeApt) => void handleRunUpgradeRadarScan(includeApt)}
          onStageItem={(item) => void handleStageRadarItem(item)}
          onSnoozeItem={(id, days) => void handleSnoozeRadarItem(id, days)}
          onPruneWorktrees={() => void handlePruneWorktrees()}
          onOpenApprovalQueue={() => setSubView('approvals')}
          onInspectTrace={(id) => setInspectedTraceId(id)}
          onAskOtto={(seed) => onAskOtto?.(seed)}
          onOpenGuardrailSettings={onNavigateToGuardrailsSettings ?? onNavigateToSettings}
        />
      )}

      {/* Sub-View 3: Dual-Perimeter Defense Plans & Active TTL WAF Leases */}
      {subView === 'defense' && (
        <OttoDefensePanel
          overview={defenseOverview}
          isLoading={isLoadingDefense}
          onRefreshDefense={onRefreshDefense ?? onRefreshOtto}
          onRefreshOtto={onRefreshOtto}
          onInspectTrace={(id) => setInspectedTraceId(id)}
          onDecideProposal={onDecideProposal}
          onAskOtto={onAskOtto}
        />
      )}

      {subView === 'traces' && (
        <div className="space-y-5">
          {/* Active & Recent 15m Post-Deploy Soak Sessions */}
          {soaks.length > 0 && (
            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                    <Clock className="w-4 h-4 text-sky-500" />
                    <span>Post-Deployment 15m Soak Sessions ({activeSoaks.length} Active)</span>
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Automatic 15-minute post-deploy stability windows enforcing DB-Safe N-3 rollback guards, Tier-0 protection, and multi-app cascade suppression.
                  </p>
                </div>
              </div>
              <div className="space-y-2">
                {soaks.slice(0, 8).map((sk) => {
                  const samples = safeParseSamples(sk.samplesJson);
                  const healthyCount = samples.filter((s) => s.healthy).length;
                  const minsLeft = Math.max(0, Math.ceil((Date.parse(sk.endsAt) - Date.now()) / 60000));
                  return (
                    <div
                      key={sk.id}
                      className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge
                            label={sk.status === 'SOAKING' ? `SOAKING (${minsLeft}m left)` : sk.status}
                            variant={
                              sk.status === 'SOAKING'
                                ? 'info'
                                : sk.status === 'HEALTHY_VERIFIED'
                                ? 'success'
                                : sk.status === 'ESCALATED_L3' || sk.status === 'ROLLED_BACK'
                                ? 'danger'
                                : 'warning'
                            }
                          />
                          <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                            {sk.appSlug}
                          </span>
                          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            {sk.releaseId} ({sk.hostingTarget})
                          </span>
                          {sk.hasDbMigration ? (
                            <BlastRadiusBadge badge="DB_MIGRATION" />
                          ) : (
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30">
                              DB-Safe N-3 Eligible
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          Samples: {healthyCount}/{samples.length} healthy
                          {sk.previousImageTag ? ` · prev tag: ${sk.previousImageTag}` : ' · no prev tag'}
                          {' · '}started {formatRelativeTime(sk.startedAt)}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        {sk.traceRunId && (
                          <button
                            type="button"
                            onClick={() => setInspectedTraceId(sk.traceRunId!)}
                            className="btn-ghost text-xs py-1 px-2.5 flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>Trace</span>
                          </button>
                        )}
                        {sk.status === 'SOAKING' && onCancelSoak && (
                          <button
                            type="button"
                            onClick={() => void onCancelSoak(sk.id)}
                            className="btn-secondary text-xs py-1 px-2.5 flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <XCircle className="w-3.5 h-3.5" />
                            <span>Cancel Soak</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Shadow Mode Graduation Feedback Strip */}
          {shadowProposals.length > 0 && (
            <div className="rounded-2xl border border-amber-500/40 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-3">
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-amber-500" />
                  <span>Shadow Mode Dry-Run Decisions ({shadowProposals.length} Pending Feedback)</span>
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Rate Otto&apos;s dry-run decisions with Agree (+1) or Disagree to track graduation precision (&ge;90% across &ge;10 runs recommended before promoting any rule to L2 Auto).
                </p>
              </div>
              <div className="space-y-2">
                {shadowProposals.slice(0, 6).map((sp) => (
                  <div
                    key={sp.id}
                    className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-2.5"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge label="SHADOW_LOGGED" variant="info" />
                        <span className="text-xs font-bold text-slate-900 dark:text-slate-100 truncate">
                          {sp.title}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-600 dark:text-slate-400">
                        {sp.rcaSummary}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        data-testid={`traces-cue-otto-${sp.id}`}
                        disabled={isKillSwitchActive || isExecutingProposalId === sp.id}
                        onClick={() => setConfirmApproveProposal(sp)}
                        className="btn-primary text-xs py-1 px-2.5 flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                        title="Record +1 Shadow agreement and execute what Otto proposed (simulating autonomous mode)"
                      >
                        <OttoIcon className="w-3.5 h-3.5" state="IDLE" />
                        <span>{isExecutingProposalId === sp.id ? 'Executing...' : 'Let Otto Handle It'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void onDecideProposal(sp.id, 'SHADOW_AGREE')}
                        className="btn-tonal text-xs py-1 px-2.5 flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                      >
                        <ThumbsUp className="w-3.5 h-3.5" />
                        <span>Agree (+1)</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void onDecideProposal(sp.id, 'SHADOW_DISAGREE')}
                        className="btn-secondary text-xs py-1 px-2.5 flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                      >
                        <ThumbsDown className="w-3.5 h-3.5" />
                        <span>Disagree</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Verbose Execution Traces Ledger */}
          <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <BrainCircuit className="w-4 h-4 text-[var(--color-accent-text)]" />
                  <span>Verbose Execution Traces &amp; Deep-Thinking Audit Ledger</span>
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Every Ask Otto turn, soak evaluation, Policy Kernel decision, and compiled execution writes an immutable scrubbed trace retained for 30 days.
                </p>
              </div>
            </div>

            {traces.length === 0 ? (
              <div className="p-8 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-center text-xs text-slate-500 dark:text-slate-400">
                No Otto traces recorded yet. Start a conversation in <strong>Ask Otto</strong> or run a steady-state sweep to inspect full step-by-step traces.
              </div>
            ) : (
              <div className="space-y-2.5">
                {traces.map((t) => {
                  const rowSummary = summarizeTraceListItem(t);
                  return (
                    <div
                      key={t.id}
                      className={`p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border flex flex-col lg:flex-row lg:items-center justify-between gap-3 ${
                        rowSummary.needsAttention
                          ? 'border-slate-200 dark:border-slate-800 border-l-4 border-l-amber-500'
                          : 'border-slate-200 dark:border-slate-800'
                      }`}
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge
                            label={t.finalState}
                            variant={
                              t.finalState === 'COMPLETED'
                                ? 'success'
                                : t.finalState === 'FAILED'
                                ? 'danger'
                                : 'warning'
                            }
                          />
                          {rowSummary.badgeLabel && (
                            <StatusBadge
                              label={rowSummary.badgeLabel}
                              variant={rowSummary.badgeVariant}
                            />
                          )}
                          <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300">
                            {t.triggerKind} · {t.domain}
                          </span>
                          {t.modelUsed && (
                            <span className="text-[11px] font-mono text-[var(--color-accent-text)] font-semibold">
                              {t.modelUsed} ({t.thinkingLevel || 'auto'})
                            </span>
                          )}
                          <span className="text-xs font-bold text-slate-900 dark:text-slate-100 truncate">
                            {rowSummary.label}
                          </span>
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-400">
                          {rowSummary.subtitle}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          <span>{t.id}</span>
                          <span>
                            Tokens: {t.inputTokens} in / {t.outputTokens} out /{' '}
                            <strong className="text-[var(--color-accent-text)]">
                              {t.thoughtTokens} thought
                            </strong>
                          </span>
                          <span>{(t.durationMs / 1000).toFixed(2)}s</span>
                          <span title={formatLocalDateTime(t.startedAt)}>
                            {formatRelativeTime(t.startedAt)}
                          </span>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => setInspectedTraceId(t.id)}
                        className={`${rowSummary.needsAttention ? 'btn-tonal' : 'btn-secondary'} text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0`}
                      >
                        <Eye className="w-3.5 h-3.5" />
                        <span>View Summary &amp; Trace</span>
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Sub-View 3: Full Phase 2 Approval Queue & Shadow Proposal Ledger */}
      {subView === 'approvals' && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Desktop Approval Queue &amp; Shadow Proposal Ledger
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Every proposal is re-validated by the compiled Rust Policy Kernel at click time. Approved Phase 2 actions execute cleanly in the Unified Console Dock (Tier A) with Post-Action Outcome Verification.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {onQueueWshUpgradeProposal && (
                <button
                  type="button"
                  data-testid="stage-wsh-upgrade-btn"
                  disabled={isStagingWshUpgrade}
                  onClick={() => void handleQueueWshUpgrade()}
                  className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                  title="Inspect cached DietPi / WSH APT updates and stage an L3 approval card"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>{isStagingWshUpgrade ? 'Staging WSH...' : 'Stage DietPi / WSH Upgrade (L3)'}</span>
                </button>
              )}
              {onQueueBuildKitPruneProposal && (
                <button
                  type="button"
                  disabled={isStagingPrune}
                  onClick={() => void handleStageBuildKitPrune()}
                  className="btn-tonal text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                  title="Stage a safe, non-destructive local BuildKit cache prune (>72h layers) into the L3 Approval Queue"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>{isStagingPrune ? 'Staging...' : 'Stage Local BuildKit Prune (L3)'}</span>
                </button>
              )}
            </div>
          </div>

          {/* Antigravity MCP Handoff Outbox (Inbound Pull Queue) */}
          {openHandoffs.length > 0 && (
            <div
              data-testid="otto-mcp-handoff-outbox"
              className="rounded-xl border border-emerald-500/35 bg-emerald-500/5 dark:bg-emerald-950/20 p-3.5 space-y-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      label={`Antigravity MCP Outbox (${openHandoffs.length} Open)`}
                      variant="success"
                    />
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Ready to Pull in Antigravity via <code className="font-mono">/otto-handoff</code>
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400">
                    Copy any command below and paste into a new Antigravity conversation (or type <code className="font-mono">/otto-handoff</code>) to pull the full scrubbed RCA, diff, and trace via <code className="font-mono">sre_agent_handoffs</code>.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={isClearingHandoffs}
                  onClick={() => void handleClearAllOpenHandoffs()}
                  className="btn-ghost text-[11px] px-2.5 py-1 whitespace-nowrap flex-shrink-0"
                >
                  {isClearingHandoffs ? 'Clearing...' : 'Clear Open Outbox'}
                </button>
              </div>
              <div className="space-y-1.5">
                {openHandoffs.slice(0, 5).map((pkt) => (
                  <div
                    key={pkt.id}
                    className="px-3 py-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0 flex-1 flex flex-wrap items-center gap-2">
                      <code className="text-[11px] font-mono font-bold text-emerald-700 dark:text-emerald-400">
                        {pkt.id}
                      </code>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                        {pkt.appSlug}
                      </span>
                      <span className="text-xs text-slate-700 dark:text-slate-300 truncate max-w-xl">
                        {pkt.summary}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handleCopyHandoffCommand(pkt)}
                        className="btn-tonal text-[11px] px-2.5 py-1 inline-flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                      >
                        {copiedHandoffId === pkt.id ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                            <span>Copied ✓</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>Copy /otto-handoff</span>
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleResolveHandoff(pkt.id)}
                        className="btn-ghost text-[11px] px-2 py-1 whitespace-nowrap flex-shrink-0"
                      >
                        Resolve
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Filters: Status Tabs + Domain Chips */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  {
                    id: 'all_open',
                    label: `All Open: L3 + Shadow (${pendingApprovals.length + shadowProposals.length})`,
                  },
                  { id: 'active', label: `Pending L3 (${pendingApprovals.length})` },
                  { id: 'shadow', label: `Shadow Burn-In (${shadowProposals.length})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setApprovalStatusFilter(tab.id)}
                  className={`px-3 py-1.5 rounded-xl text-xs font-mono font-semibold border transition-colors cursor-pointer ${
                    approvalStatusFilter === tab.id
                      ? 'bg-[var(--color-brand-subtle)] text-[var(--color-brand-text)] border-[var(--color-brand-ring)]'
                      : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(['ALL', 'HEAL', 'DEFENSE', 'UPGRADE', 'BUG_DIAGNOSTIC'] as const).map((dom) => (
                <button
                  key={dom}
                  type="button"
                  onClick={() => setApprovalDomainFilter(dom)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-mono border cursor-pointer ${
                    approvalDomainFilter === dom
                      ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-slate-900 dark:border-slate-100 font-bold'
                      : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                  }`}
                >
                  {dom}
                </button>
              ))}
            </div>
          </div>

          {filteredProposals.length === 0 ? (
            <div className="p-8 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-center text-xs text-slate-500 dark:text-slate-400">
              All open actionables are clear. New high-impact proposals from <strong>Ask Otto</strong>, 15m soak monitoring, or steady-state sweeps appear here; previously addressed items live inside the collapsible zippy below.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredProposals.map((p) => {
                const flags = safeParseStringArray(p.blastRadiusFlagsJson);
                const isExpanded = Boolean(expandedProposalIds[p.id]);
                const isExecutingThis = isExecutingProposalId === p.id;
                return (
                  <div
                    key={p.id}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge
                            label={p.status}
                            variant={
                              p.status === 'PENDING_APPROVAL'
                                ? 'warning'
                                : p.status === 'VERIFIED' ||
                                  p.status === 'ROLLED_BACK' ||
                                  p.status.includes('APPROVED') ||
                                  p.status === 'SHADOW_AGREED'
                                ? 'success'
                                : p.status === 'REJECTED' ||
                                  p.status === 'FAILED' ||
                                  p.status === 'BLOCKED'
                                ? 'danger'
                                : 'info'
                            }
                          />
                          <StatusBadge label={p.domain} variant="neutral" />
                          <StatusBadge label={p.classification} variant="accent" />
                          <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                            {p.title}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          action: {p.actionId} · target: {p.assetSlug} ({p.assetTier}) · confidence:{' '}
                          {Math.round(p.confidence * 100)}% · {formatRelativeTime(p.createdAt)}
                        </div>
                        {flags.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            {flags.map((flag) => (
                              <BlastRadiusBadge key={flag} badge={flag} />
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        {p.traceRunId && (
                          <button
                            type="button"
                            onClick={() => setInspectedTraceId(p.traceRunId!)}
                            className="btn-ghost text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>Trace</span>
                          </button>
                        )}
                        {onAskOtto && (
                          <button
                            type="button"
                            onClick={() =>
                              onAskOtto({
                                kind: 'app_release',
                                entityId: p.id,
                                originView: 'agent',
                                title: `Proposal: ${p.title}`,
                                severity: p.severity,
                                summary: `Action ${p.actionId} targeting ${p.assetSlug} (${p.assetTier}): ${p.rcaSummary}`,
                                metadata: { actionId: p.actionId, assetSlug: p.assetSlug, status: p.status },
                                starterPrompts: [
                                  `Explain the blast radius and rollback plan for proposal "${p.title}".`,
                                  `Should I approve or reject "${p.actionId}" on ${p.assetSlug}?`,
                                ],
                              })
                            }
                            className="btn-tonal text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                          >
                            <OttoIcon className="w-3.5 h-3.5" />
                            <span>Ask Otto</span>
                          </button>
                        )}
                        {(() => {
                          const queuedPkt = openHandoffs.find((h) => h.proposalId === p.id);
                          if (queuedPkt) {
                            const isCopied = copiedHandoffId === queuedPkt.id;
                            return (
                              <button
                                type="button"
                                data-testid={`mcp-handoff-queued-${p.id}`}
                                onClick={() => void handleCopyHandoffCommand(queuedPkt)}
                                className="btn-tonal text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 border border-emerald-500/40 text-emerald-800 dark:text-emerald-300"
                                title={`Queued as ${queuedPkt.id} — click to copy "/otto-handoff ${queuedPkt.id}" for Antigravity`}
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
                              disabled={sendingHandoffProposalId === p.id}
                              onClick={() => void handleSendProposalToAntigravityMcp(p)}
                              className="btn-secondary text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                              title="Publish scrubbed proposal, diff & trace to sre_agent_handoffs and copy /otto-handoff prompt for Antigravity"
                            >
                              <Send className="w-3.5 h-3.5" />
                              <span>{sendingHandoffProposalId === p.id ? 'Sending...' : 'Send to Antigravity MCP'}</span>
                            </button>
                          );
                        })()}
                        {p.status === 'SHADOW_LOGGED' && (
                          <>
                            <button
                              type="button"
                              data-testid={`approvals-cue-otto-${p.id}`}
                              disabled={isKillSwitchActive || isExecutingThis}
                              onClick={() => setConfirmApproveProposal(p)}
                              className="btn-primary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50"
                              title="Record +1 Shadow agreement and execute what Otto proposed (simulating autonomous mode)"
                            >
                              <OttoIcon className="w-3.5 h-3.5" state="IDLE" />
                              <span>{isExecutingThis ? 'Executing...' : 'Let Otto Handle It'}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void onDecideProposal(p.id, 'SHADOW_AGREE')}
                              className="btn-tonal text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                            >
                              <ThumbsUp className="w-3.5 h-3.5" />
                              <span>Agree (+1)</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void onDecideProposal(p.id, 'SHADOW_DISAGREE')}
                              className="btn-secondary text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                            >
                              <ThumbsDown className="w-3.5 h-3.5" />
                              <span>Disagree</span>
                            </button>
                          </>
                        )}
                        {p.status === 'PENDING_APPROVAL' && (
                          <>
                            <button
                              type="button"
                              disabled={isExecutingThis}
                              onClick={() => setConfirmApproveProposal(p)}
                              className="btn-primary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                            >
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>{isExecutingThis ? 'Executing...' : 'Approve & Execute'}</span>
                            </button>
                            <button
                              type="button"
                              disabled={isExecutingThis}
                              onClick={() => void onDecideProposal(p.id, 'SNOOZE_24H')}
                              className="btn-secondary text-xs whitespace-nowrap flex-shrink-0"
                            >
                              Snooze 24h
                            </button>
                            <button
                              type="button"
                              disabled={isExecutingThis}
                              onClick={() => void onDecideProposal(p.id, 'REJECT')}
                              className="btn-danger text-xs whitespace-nowrap flex-shrink-0"
                            >
                              Reject
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {p.rcaSummary && (
                      <p className="text-xs text-slate-700 dark:text-slate-300">{p.rcaSummary}</p>
                    )}

                    {(() => {
                      if (p.status !== 'SUPERSEDED' || !p.verificationResultJson) return null;
                      try {
                        const parsed = JSON.parse(p.verificationResultJson) as {
                          autoDismissed?: boolean;
                          dismissReason?: string;
                        };
                        if (!parsed.autoDismissed || !parsed.dismissReason) return null;
                        return (
                          <div className="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-[11px] text-slate-700 dark:text-slate-300">
                            <span className="font-semibold text-slate-900 dark:text-slate-100">
                              Auto-dismissed:{' '}
                            </span>
                            {parsed.dismissReason.replace(/^Auto-dismissed:\s*/i, '')}
                          </div>
                        );
                      } catch {
                        return null;
                      }
                    })()}

                    {/* Expandable Scrubbed Params, Evidence & Verification Outcome */}
                    <div className="pt-1">
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedProposalIds((prev) => ({ ...prev, [p.id]: !prev[p.id] }))
                        }
                        className="text-[11px] font-mono text-slate-500 hover:text-[var(--color-brand-text)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {isExpanded ? 'Hide Parameters & Verification' : 'Inspect Parameters, Rollback Vector & Verification'}
                        </span>
                      </button>

                      {isExpanded && (
                        <div className="mt-2 space-y-2.5 text-xs">
                          {p.diffPreview && (
                            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-[11px] overflow-x-auto max-h-64">
                              <div className="text-[10px] uppercase text-slate-500 mb-1">
                                Verified Unified Diff Preview
                              </div>
                              <pre className="whitespace-pre-wrap break-all">{p.diffPreview}</pre>
                            </div>
                          )}
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-[11px] overflow-x-auto">
                              <div className="text-[10px] uppercase text-slate-500 mb-1">
                                Compiled Parameters
                              </div>
                              <pre className="whitespace-pre-wrap break-all">{p.paramsJson}</pre>
                            </div>
                            <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-[11px] overflow-x-auto">
                              <div className="text-[10px] uppercase text-slate-500 mb-1">
                                {p.verificationResultJson ? 'Post-Action Verification Result' : 'Rollback / Policy Vector'}
                              </div>
                              <pre className="whitespace-pre-wrap break-all">
                                {p.verificationResultJson || p.rollbackPlanJson || '{}'}
                              </pre>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Collapsible Zippy for Addressed / Verified / Dismissed Proposals */}
          {addressedProposals.length > 0 && (
            <div
              data-testid="approvals-addressed-zippy"
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 overflow-hidden"
            >
              <button
                type="button"
                data-testid="approvals-addressed-zippy-toggle"
                onClick={() => setShowAddressedProposalsZippy((prev) => !prev)}
                className="w-full px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-left hover:bg-slate-100/80 dark:hover:bg-slate-900/70 transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  {showAddressedProposalsZippy ? (
                    <ChevronDown className="w-4 h-4 text-slate-500" />
                  ) : (
                    <ChevronRight className="w-4 h-4 text-slate-500" />
                  )}
                  <span>Addressed &amp; History ({addressedProposals.length})</span>
                </div>
                <span className="text-[11px] font-mono text-slate-500">
                  Verified, agreed, snoozed, and dismissed proposals
                </span>
              </button>

              {showAddressedProposalsZippy && (
                <div className="divide-y divide-slate-200/80 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
                  {addressedProposals.slice(0, 25).map((p) => (
                    <div
                      key={p.id}
                      data-testid={`addressed-proposal-${p.id}`}
                      className="px-4 py-2.5 bg-white dark:bg-slate-900 flex flex-wrap items-center justify-between gap-2 text-xs"
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge
                            label={p.status}
                            variant={
                              p.status === 'VERIFIED' ||
                              p.status === 'ROLLED_BACK' ||
                              p.status === 'SHADOW_AGREED' ||
                              p.status.includes('APPROVED')
                                ? 'success'
                                : p.status === 'REJECTED' ||
                                  p.status === 'FAILED' ||
                                  p.status === 'BLOCKED'
                                ? 'danger'
                                : 'neutral'
                            }
                          />
                          <StatusBadge label={p.domain} variant="neutral" />
                          <span className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                            {p.title}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          {p.actionId} · {p.assetSlug} · {formatRelativeTime(p.decidedAt || p.createdAt)}
                        </div>
                      </div>
                      {p.traceRunId && (
                        <button
                          type="button"
                          onClick={() => setInspectedTraceId(p.traceRunId!)}
                          className="btn-ghost text-[11px] px-2.5 py-1 inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>Trace</span>
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Sub-View 4: Policy Matrix, Circuit Breaker & Compile-Time L4 Hard-Blocked Invariants */}
      {subView === 'policies' && (
        <div className="space-y-5">
          {policyError && (
            <div className="p-3.5 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-500/40 text-xs text-rose-700 dark:text-rose-300">
              {policyError}
            </div>
          )}

          {/* Circuit Breaker & Settings Boundary Card */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2">
                  <AlertOctagon
                    className={`w-4 h-4 ${
                      isCircuitTripped ? 'text-rose-500' : 'text-emerald-500'
                    }`}
                  />
                  <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Autonomous Circuit Breaker
                  </h3>
                  <StatusBadge
                    label={lifecycle?.circuitBreakerState || 'CLOSED'}
                    variant={isCircuitTripped ? 'danger' : 'success'}
                  />
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Auto-trips after 2 consecutive autonomous failures, freezing L2 execution until manually inspected and reset.
                </p>
              </div>
              {isCircuitTripped && (
                <button
                  type="button"
                  onClick={() => void onResetCircuitBreaker()}
                  className="btn-primary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset Breaker</span>
                </button>
              )}
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-[var(--color-brand-text)]" />
                  <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Credentials, AI Budgets &amp; Gatekeeper Key
                  </h3>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Gemini DPAPI keys, daily Tier-2 caps, Pushover routing, and <code className="font-mono">sre-agent-wsh</code> connector diagnostics live in Settings.
                </p>
              </div>
              {onNavigateToSettings && (
                <button
                  type="button"
                  onClick={onNavigateToSettings}
                  className="btn-secondary text-xs whitespace-nowrap flex-shrink-0"
                >
                  Open Settings →
                </button>
              )}
            </div>
          </div>

          {/* WSH Autonomous Execution Guardrails Quick-Controls */}
          {(() => {
            const localHr = new Date().getHours();
            const sHr = wshGuardrails.wshMaintenanceStartHour;
            const eHr = wshGuardrails.wshMaintenanceEndHour;
            const inWindow =
              !wshGuardrails.wshMaintenanceWindowEnabled ||
              sHr === eHr ||
              (sHr < eHr ? localHr >= sHr && localHr < eHr : localHr >= sHr || localHr < eHr);
            const windowLabel = `${String(sHr).padStart(2, '0')}:00–${String(eHr).padStart(2, '0')}:00`;
            return (
              <div
                data-testid="policy-wsh-guardrails-card"
                className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-sm space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Clock className="w-4 h-4 text-[var(--color-brand-text)]" />
                    <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                      WSH Autonomous Execution Guardrails
                    </h3>
                    <StatusBadge
                      label={
                        !wshGuardrails.wshMaintenanceWindowEnabled
                          ? 'ALL-HOURS 24/7 READY'
                          : inWindow
                          ? `IN WINDOW (${windowLabel})`
                          : `OUTSIDE WINDOW (${windowLabel} DEFERRED)`
                      }
                      variant={
                        !wshGuardrails.wshMaintenanceWindowEnabled || inWindow ? 'success' : 'warning'
                      }
                    />
                  </div>
                  {(onNavigateToGuardrailsSettings || onNavigateToSettings) && (
                    <button
                      type="button"
                      onClick={onNavigateToGuardrailsSettings ?? onNavigateToSettings}
                      className="btn-ghost text-xs py-1 px-2.5 whitespace-nowrap flex-shrink-0"
                    >
                      Customize Window Hours →
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <div className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Restrict L2 WSH Upgrades &amp; Reboots to Maintenance Window ({windowLabel})
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        Turn OFF for immediate 24/7 autonomous WSH APT, DietPi OS, <code className="font-mono">cloudflared</code>, and reboot execution whenever sweeps run.
                      </div>
                    </div>
                    <div data-testid="policy-wsh-maint-window-toggle">
                      <ToggleSwitch
                        className="items-center! py-0! shrink-0"
                        disabled={isSavingWshGuardrail}
                        checked={wshGuardrails.wshMaintenanceWindowEnabled}
                        onChange={(checked) =>
                          void handleSaveWshGuardrailPatch({ wshMaintenanceWindowEnabled: checked })
                        }
                        aria-label="Restrict L2 WSH Upgrades to Maintenance Window"
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Escalate High-Risk WSH APT Packages to L3
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        When OFF (default), <code className="font-mono">L2 Auto</code> updates all APT &amp; DietPi OS packages autonomously (including Docker, kernel, OpenSSL, libc).
                      </div>
                    </div>
                    <div data-testid="policy-wsh-high-risk-escalate-toggle">
                      <ToggleSwitch
                        className="items-center! py-0! shrink-0"
                        disabled={isSavingWshGuardrail}
                        checked={Boolean(wshGuardrails.wshEscalateHighRiskApt)}
                        onChange={(checked) =>
                          void handleSaveWshGuardrailPatch({ wshEscalateHighRiskApt: checked })
                        }
                        aria-label="Escalate High-Risk WSH APT Packages to L3"
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Auto-Stage Routine NPM Patches
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        When OFF (default), Otto only proposes/stages security CVEs (<code className="font-mono">NPM_CVE</code>) and leaves routine <code className="font-mono">NPM_PATCH</code> bumps passive for build-time handling.
                      </div>
                    </div>
                    <div data-testid="policy-auto-stage-npm-patches-toggle">
                      <ToggleSwitch
                        className="items-center! py-0! shrink-0"
                        disabled={isSavingWshGuardrail}
                        checked={Boolean(wshGuardrails.autoStageNpmPatches)}
                        onChange={(checked) =>
                          void handleSaveWshGuardrailPatch({ autoStageNpmPatches: checked })
                        }
                        aria-label="Auto-Stage Routine NPM Patches"
                      />
                    </div>
                  </div>
                </div>
              </div>
            );
          })()}

          {/* Per-Action Policy Matrix (Clamped to Compile-Time Ceiling) */}
          <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Compiled Action Broker Policy Matrix ({policies.length} Actions)
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Every compiled Otto task supports <strong>L2 Auto (Full Autonomous)</strong> when explicitly configured below (safe defaults remain Shadow or Desktop L3 Approval until promoted). Immutable <code className="font-mono">L4-01..06</code> safety invariants, Kill-Switch, Circuit Breaker, cooldowns, and optional WSH guardrails remain strictly enforced.
                </p>
              </div>
              {onApplyBurnInPreset && (
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    data-testid="burn-in-preset-full-shadow"
                    disabled={isApplyingPreset}
                    onClick={() => void handleApplyBurnInPreset('full_shadow')}
                    className={`${
                      burnInMetrics.isFullShadow ? 'btn-primary' : 'btn-tonal'
                    } text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50`}
                    title="Set all operational policies to L1 Shadow (Dry-Run) for safe burn-in evaluation"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>100% Shadow Burn-In</span>
                  </button>
                  <button
                    type="button"
                    data-testid="burn-in-preset-hybrid"
                    disabled={isApplyingPreset}
                    onClick={() => void handleApplyBurnInPreset('hybrid_default')}
                    className={`${
                      burnInMetrics.isHybridDefault ? 'btn-primary' : 'btn-secondary'
                    } text-xs inline-flex items-center gap-1.5 whitespace-nowrap flex-shrink-0 disabled:opacity-50`}
                    title="Restore default burn-in mix (Shadow dry-runs for heals/defense + L3 Desktop Approval for upgrades & restarts)"
                  >
                    <Sliders className="w-3.5 h-3.5" />
                    <span>Hybrid Burn-In (Default)</span>
                  </button>
                </div>
              )}
            </div>

            <div className="space-y-2.5">
              {policies.map((pol) => (
                <div
                  key={pol.actionId}
                  className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                        {pol.label}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 font-mono text-[10px] text-slate-600 dark:text-slate-300">
                        {pol.domain} · {pol.assetTier}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400 tabular-nums">
                        Ceiling: {pol.maxAllowedMode} · Cooldown: {Math.round(pol.cooldownSecs / 60)}m
                      </span>
                      {pol.shadowRunsCount > 0 && (() => {
                        const pct = Math.round((pol.shadowAgreedCount / pol.shadowRunsCount) * 100);
                        const ready = pol.shadowRunsCount >= 10 && pct >= 90;
                        return (
                          <span
                            className={`text-[10px] font-mono tabular-nums px-1.5 py-0.5 rounded border ${
                              ready
                                ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/35 font-bold'
                                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                            }`}
                          >
                            Shadow: {pol.shadowAgreedCount}/{pol.shadowRunsCount} ({pct}%){ready ? ' · Ready for L2' : ''}
                          </span>
                        );
                      })()}
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400">{pol.description}</p>
                  </div>

                  <div className="w-full sm:w-52 shrink-0">
                    <CustomSelect
                      value={pol.mode}
                      onChange={(val) => void handlePolicyModeChange(pol.actionId, val)}
                      options={allowedOptionsForPolicy(pol.maxAllowedMode)}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Compile-Time Immutable L4 Hard-Blocked Invariants */}
          <div className="rounded-2xl border border-rose-500/40 bg-white dark:bg-slate-900 p-5 shadow-sm space-y-4">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Compile-Time Immutable L4 Hard-Blocked Invariants ({l4Invariants.length})
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Compiled directly into Rust (<code className="font-mono">otto_policy.rs</code>). Cannot be overridden by UI toggles, SQLite edits, or LLM prompts.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {l4Invariants.map((inv) => (
                <div
                  key={inv.id}
                  className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-rose-700 dark:text-rose-400 flex items-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>{inv.id}</span>
                    </span>
                    <StatusBadge label={inv.category} variant="danger" />
                  </div>
                  <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                    {inv.title}
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                    {inv.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Verbose Trace & Deep-Thinking Slide-Over Inspector */}
      <OttoTraceInspectorDrawer
        traceRunId={inspectedTraceId}
        isOpen={Boolean(inspectedTraceId)}
        onClose={() => setInspectedTraceId(null)}
      />

      {/* L3 Desktop Approval & Shadow Autonomous Simulation Confirmation Modal */}
      <ConfirmDangerModal
        isOpen={Boolean(confirmApproveProposal)}
        title={
          confirmApproveProposal
            ? confirmApproveProposal.status === 'SHADOW_LOGGED'
              ? `Let Otto Handle It (Shadow Simulation): ${confirmApproveProposal.title}`
              : `Approve & Execute: ${confirmApproveProposal.title}`
            : 'Approve L3 Action'
        }
        description={
          confirmApproveProposal
            ? confirmApproveProposal.status === 'SHADOW_LOGGED'
              ? `Otto will record +1 Shadow agreement, re-validate "${confirmApproveProposal.actionId}" targeting "${confirmApproveProposal.assetSlug}" (${confirmApproveProposal.assetTier}) through the compiled Rust Policy Kernel, stream live output in Tier A Console Dock, and run Post-Action Outcome Verification.\n\nSummary: ${confirmApproveProposal.rcaSummary || confirmApproveProposal.title}`
              : `Otto will re-validate "${confirmApproveProposal.actionId}" targeting "${confirmApproveProposal.assetSlug}" (${confirmApproveProposal.assetTier}) through the compiled Rust Policy Kernel, stream live output in Tier A Console Dock, and run Post-Action Outcome Verification.\n\nSummary: ${confirmApproveProposal.rcaSummary || confirmApproveProposal.title}`
            : ''
        }
        confirmWord={
          confirmApproveProposal?.assetTier === 'TIER0_CRITICAL' ? 'CONFIRM' : undefined
        }
        confirmLabel={
          confirmApproveProposal?.status === 'SHADOW_LOGGED'
            ? 'Let Otto Handle It'
            : 'Approve & Execute'
        }
        onCancel={() => setConfirmApproveProposal(null)}
        onConfirm={() => {
          if (confirmApproveProposal) {
            void handleConfirmExecuteProposal(confirmApproveProposal);
          }
        }}
      />

      {/* Upgrade Radar Autonomous Simulation Confirmation Modal */}
      {(() => {
        const cueMeta = confirmCueRadarItem
          ? getOttoRadarCueAction(confirmCueRadarItem, proposals)
          : null;
        return (
          <ConfirmDangerModal
            isOpen={Boolean(confirmCueRadarItem && cueMeta)}
            title={cueMeta?.confirmTitle || 'Let Otto Handle Upgrade'}
            description={cueMeta?.confirmDescription || ''}
            confirmWord={cueMeta?.assetTier === 'TIER0_CRITICAL' ? 'CONFIRM' : undefined}
            confirmLabel={cueMeta?.label || 'Let Otto Handle It'}
            isProcessing={Boolean(confirmCueRadarItem && cueingRadarItemId === confirmCueRadarItem.id)}
            onCancel={() => setConfirmCueRadarItem(null)}
            onConfirm={() => {
              if (confirmCueRadarItem) {
                void handleConfirmCueRadarItem(confirmCueRadarItem);
              }
            }}
          />
        );
      })()}
    </div>
  );
};
