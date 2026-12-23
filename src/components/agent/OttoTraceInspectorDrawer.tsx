import React, { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { SegmentedControl, StatusBadge } from '@lagosr/panorama-ui-kit';
import {
  AlertTriangle,
  BrainCircuit,
  Check,
  CheckCircle2,
  ChevronRight,
  Clock,
  Copy,
  FileCode2,
  Lightbulb,
  SearchCheck,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  X,
} from 'lucide-react';
import { formatLocalDateTime } from '../../lib/formatters';
import {
  extractPlainEnglishTraceBrief,
  type PlainEnglishTraceBrief,
  type TraceActionableItem,
  type TraceRiskLevel,
} from '../../lib/otto-trace-summary';
import type {
  OttoReasoningEvidenceKv,
  OttoTraceDebugBundleDto,
  OttoTraceDetailDto,
} from '../../lib/types';
import { OttoIcon } from './OttoAvatar';
import { OttoMarkdownRenderer } from './OttoMarkdownRenderer';

export function parseTraceStepEvidence(rawJson?: string | null): OttoReasoningEvidenceKv[] {
  const trimmed = (rawJson || '').trim();
  if (!trimmed.startsWith('{')) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const obj = parsed as Record<string, unknown>;
  const out: OttoReasoningEvidenceKv[] = [];
  const handled = new Set<string>();

  const pushKv = (label: string, value: string, tone: OttoReasoningEvidenceKv['tone'] = 'muted') => {
    if (value.trim() && out.length < 12) {
      out.push({ label, value, tone });
    }
  };
  const strOf = (k: string): string | null => {
    const v = obj[k];
    return typeof v === 'string' && v.trim() ? v.trim() : null;
  };
  const boolOf = (k: string): boolean | null => (typeof obj[k] === 'boolean' ? (obj[k] as boolean) : null);
  const numOf = (k: string): number | null => (typeof obj[k] === 'number' ? (obj[k] as number) : null);

  const policyMode = strOf('policyMode');
  if (policyMode) {
    handled.add('policyMode');
    pushKv('Policy Mode', policyMode, policyMode === 'L2_AUTO' ? 'ok' : 'info');
  }
  const actionId = strOf('actionId');
  if (actionId) {
    handled.add('actionId');
    pushKv('Action', actionId, 'info');
  }
  const alertKey = strOf('alertKey');
  if (alertKey) {
    handled.add('alertKey');
    pushKv('Alert Key', alertKey, 'muted');
  }
  const runningVersion = strOf('runningVersion');
  if (runningVersion) {
    handled.add('runningVersion');
    pushKv('Running Version', runningVersion, 'muted');
  }
  const latestVersion = strOf('latestVersion');
  if (latestVersion) {
    handled.add('latestVersion');
    pushKv('Latest Version', latestVersion, 'info');
  }
  const maintenanceWindow = strOf('maintenanceWindow');
  if (maintenanceWindow) {
    handled.add('maintenanceWindow');
    pushKv('Maintenance Window', maintenanceWindow, 'info');
  }
  const inMaint = boolOf('inMaintenanceWindow');
  if (inMaint !== null) {
    handled.add('inMaintenanceWindow');
    pushKv('Window Active', inMaint ? 'Inside Window' : 'Deferred Until Window', inMaint ? 'ok' : 'warn');
  }
  const killSwitch = boolOf('killSwitchActive');
  if (killSwitch !== null) {
    handled.add('killSwitchActive');
    pushKv('Kill-Switch', killSwitch ? 'ENGAGED' : 'Off', killSwitch ? 'danger' : 'ok');
  }
  const breaker = strOf('circuitBreakerState');
  if (breaker) {
    handled.add('circuitBreakerState');
    pushKv('Circuit Breaker', breaker, breaker === 'TRIPPED' ? 'danger' : 'ok');
  }
  const cooldownActive = boolOf('cooldownActive');
  if (cooldownActive !== null) {
    handled.add('cooldownActive');
    pushKv('Cooldown', cooldownActive ? 'Active' : 'Clear', cooldownActive ? 'warn' : 'ok');
  }
  const hourlyL2 = numOf('hourlyL2Count');
  if (hourlyL2 !== null) {
    handled.add('hourlyL2Count');
    const cap = numOf('hourlyL2Cap') ?? 3;
    handled.add('hourlyL2Cap');
    pushKv('Hourly L2 Budget', `${hourlyL2}/${cap}`, hourlyL2 >= cap ? 'warn' : 'ok');
  }
  const exitCode = numOf('exitCode');
  if (exitCode !== null) {
    handled.add('exitCode');
    pushKv('Exit Code', String(exitCode), exitCode === 0 ? 'ok' : 'danger');
  }
  const verified = boolOf('verified');
  if (verified !== null) {
    handled.add('verified');
    pushKv('Verified', verified ? 'Yes' : 'No', verified ? 'ok' : 'danger');
  }
  const rebootReq = boolOf('rebootRequired');
  if (rebootReq !== null) {
    handled.add('rebootRequired');
    pushKv('Reboot Required', rebootReq ? 'Yes' : 'No', rebootReq ? 'warn' : 'ok');
  }
  const reason = strOf('reason');
  if (reason) {
    handled.add('reason');
    pushKv('Reason', reason, 'muted');
  }

  for (const k of Object.keys(obj).sort()) {
    if (handled.has(k) || k === 'outputTail' || out.length >= 12) continue;
    const v = obj[k];
    if (typeof v === 'string' && v.trim()) {
      pushKv(k, v.trim().slice(0, 64), 'muted');
    } else if (typeof v === 'number') {
      pushKv(k, String(v), 'muted');
    } else if (typeof v === 'boolean') {
      pushKv(k, v ? 'Yes' : 'No', 'muted');
    } else if (Array.isArray(v)) {
      pushKv(k, `${v.length} item(s)`, 'muted');
    }
  }

  return out;
}

export function evidenceToneClass(tone?: string | null): string {
  switch (tone) {
    case 'ok':
      return 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25';
    case 'warn':
      return 'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/25';
    case 'danger':
      return 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25';
    case 'info':
      return 'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/25';
    default:
      return 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700';
  }
}

export interface NormalizedTraceStepPresentation {
  headline: string;
  detail: string;
  evidence: OttoReasoningEvidenceKv[];
  commandOutput: string | null;
  prettyPayload: string | null;
}

function summarizeReceiptObject(obj: Record<string, unknown>): string {
  if (typeof obj.summary === 'string' && obj.summary.trim()) {
    return obj.summary.trim();
  }
  if (typeof obj.detail === 'string' && obj.detail.trim()) {
    return obj.detail.trim();
  }
  if (typeof obj.execDetail === 'string' && obj.execDetail.trim()) {
    return obj.execDetail.trim();
  }
  const parts: string[] = [];
  if (typeof obj.exitCode === 'number') {
    parts.push(`Exit ${obj.exitCode}`);
  }
  if (typeof obj.verified === 'boolean') {
    parts.push(obj.verified ? 'Verified PASS' : 'Verification FAILED');
  }
  if (typeof obj.rebootRequired === 'boolean') {
    parts.push(obj.rebootRequired ? 'Reboot required' : 'No reboot required');
  }
  if (typeof obj.runningVersion === 'string' && obj.runningVersion.trim()) {
    parts.push(`Running ${obj.runningVersion.trim()}`);
  }
  return parts.length > 0 ? parts.join(' · ') : 'Structured step verification recorded';
}

function tryParseJsonObject(raw?: string | null): Record<string, unknown> | null {
  const trimmed = (raw || '').trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // ignore malformed JSON
  }
  return null;
}

function extractOutputTail(obj: Record<string, unknown> | null): string | null {
  if (!obj) return null;
  const tail = obj.outputTail;
  if (!Array.isArray(tail)) return null;
  const lines = tail.filter((line): line is string => typeof line === 'string');
  return lines.length > 0 ? lines.join('\n') : null;
}

/**
 * Normalizes trace/reasoning steps whose `title` or `payloadJson` contains raw JSON receipts
 * (e.g., `OUTCOME_VERIFY`) into a clean human-readable headline, merged evidence chips,
 * terminal command output (`outputTail`), and pretty-printed JSON payload.
 */
export function normalizeTraceStepPresentation(step: {
  stepType: string;
  title: string;
  detail?: string | null;
  evidence?: OttoReasoningEvidenceKv[];
  payloadJson?: string | null;
}): NormalizedTraceStepPresentation {
  const titleObj = tryParseJsonObject(step.title);
  const payloadObj = tryParseJsonObject(step.payloadJson);

  const headline = titleObj
    ? step.stepType.trim().toUpperCase() === 'OUTCOME_VERIFY'
      ? `Outcome Verification · ${summarizeReceiptObject(titleObj)}`
      : summarizeReceiptObject(titleObj)
    : step.title;

  let mergedPayloadObj: Record<string, unknown> | null = null;
  if (titleObj && payloadObj) {
    mergedPayloadObj = { ...titleObj, ...payloadObj };
  } else if (payloadObj) {
    mergedPayloadObj = payloadObj;
  } else if (titleObj) {
    mergedPayloadObj = titleObj;
  }

  const commandOutput = extractOutputTail(mergedPayloadObj) ?? extractOutputTail(titleObj);

  const evidence: OttoReasoningEvidenceKv[] = [];
  const seenLabels = new Set<string>();
  const pushEvidenceList = (list: OttoReasoningEvidenceKv[]) => {
    for (const kv of list) {
      if (evidence.length >= 12) break;
      if (!seenLabels.has(kv.label)) {
        seenLabels.add(kv.label);
        evidence.push(kv);
      }
    }
  };
  if (step.evidence && step.evidence.length > 0) {
    pushEvidenceList(step.evidence);
  }
  if (titleObj) {
    pushEvidenceList(parseTraceStepEvidence(JSON.stringify(titleObj)));
  }
  if (payloadObj) {
    pushEvidenceList(parseTraceStepEvidence(JSON.stringify(payloadObj)));
  }

  const trimmedDetail = (step.detail || '').trim();
  const execDetail =
    payloadObj && typeof payloadObj.execDetail === 'string' && payloadObj.execDetail.trim()
      ? payloadObj.execDetail.trim()
      : null;
  const detail =
    execDetail ??
    (trimmedDetail && !tryParseJsonObject(trimmedDetail)
      ? trimmedDetail
      : summarizeReceiptObject(mergedPayloadObj ?? {}));

  const prettyPayload = mergedPayloadObj
    ? JSON.stringify(mergedPayloadObj, null, 2)
    : step.payloadJson && step.payloadJson.trim()
    ? step.payloadJson.trim()
    : null;

  return {
    headline,
    detail,
    evidence,
    commandOutput,
    prettyPayload,
  };
}

function actionableAccentClass(item: TraceActionableItem): string {
  if (item.severity === 'CRITICAL') {
    return 'border-l-4 border-l-rose-600 dark:border-l-rose-500 border-slate-200 dark:border-slate-800';
  }
  if (item.kind === 'APPROVAL_REQUIRED') {
    return 'border-l-4 border-l-amber-500 border-slate-200 dark:border-slate-800';
  }
  if (item.kind === 'SECURITY_FIX') {
    return 'border-l-4 border-l-rose-500 border-slate-200 dark:border-slate-800';
  }
  if (item.kind === 'DEPLOY_GATED') {
    return 'border-l-4 border-l-sky-500 border-slate-200 dark:border-slate-800';
  }
  return 'border-l-4 border-l-[var(--color-brand)] border-slate-200 dark:border-slate-800';
}

function actionableBadgeVariant(item: TraceActionableItem): 'danger' | 'warning' | 'info' | 'success' | 'neutral' {
  if (item.severity === 'CRITICAL' || item.kind === 'SECURITY_FIX') return 'danger';
  if (item.kind === 'APPROVAL_REQUIRED') return 'warning';
  if (item.kind === 'DEPLOY_GATED') return 'info';
  return 'neutral';
}

function riskBadgeMeta(level: TraceRiskLevel): { label: string; variant: 'success' | 'warning' | 'danger' | 'info' | 'neutral' } {
  switch (level) {
    case 'LOW':
      return { label: 'Low / Isolated Risk', variant: 'success' };
    case 'MEDIUM':
      return { label: 'Moderate Risk', variant: 'warning' };
    case 'HIGH':
      return { label: 'High Risk', variant: 'danger' };
    case 'CRITICAL':
      return { label: 'Critical Risk', variant: 'danger' };
    default:
      return { label: 'Informational', variant: 'neutral' };
  }
}

export const OttoTraceBriefCard: React.FC<{ brief: PlainEnglishTraceBrief }> = ({ brief }) => {
  const riskMeta = riskBadgeMeta(brief.riskLevel);
  return (
    <section
      data-testid="otto-trace-plain-english-brief"
      className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 sm:p-5 shadow-sm space-y-4"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-2.5">
        <div className="space-y-1 min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-[var(--color-brand-text)]">
              Plain-English Summary
            </span>
            {brief.hasActionableItems ? (
              <StatusBadge
                label={`${brief.actionableItems.length} Actionable Item${brief.actionableItems.length === 1 ? '' : 's'}`}
                variant="warning"
              />
            ) : (
              <StatusBadge label="No Action Required" variant="success" />
            )}
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-slate-100 leading-snug">
            {brief.headline}
          </h3>
        </div>
        {brief.riskLevel !== 'NONE' && (
          <StatusBadge label={riskMeta.label} variant={riskMeta.variant} />
        )}
      </div>

      {/* What Was Found vs What Otto Suggests */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 border-l-4 border-l-slate-400 dark:border-l-slate-500 bg-slate-50 dark:bg-slate-950 p-3.5 space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-mono font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
            <SearchCheck className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400 shrink-0" />
            <span>What Was Found</span>
          </div>
          <p className="text-xs sm:text-[13px] leading-relaxed text-slate-800 dark:text-slate-200">
            {brief.whatWasFound}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 border-l-4 border-l-emerald-500 bg-slate-50 dark:bg-slate-950 p-3.5 space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-mono font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
            <Lightbulb className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <span>What Otto Suggests</span>
          </div>
          <p className="text-xs sm:text-[13px] leading-relaxed text-slate-800 dark:text-slate-200">
            {brief.whatIsSuggested}
          </p>
        </div>
      </div>

      {/* Risk & Blast Radius Strip */}
      {brief.riskSummary && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 flex items-start gap-2.5">
          {brief.riskLevel === 'LOW' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
          )}
          <div className="min-w-0 space-y-0.5">
            <div className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Risk &amp; Blast Radius
            </div>
            <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {brief.riskSummary}
            </p>
          </div>
        </div>
      )}

      {/* Actionable Items Callout List */}
      {brief.actionableItems.length > 0 && (
        <div className="space-y-2.5 pt-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-mono font-bold uppercase tracking-wider text-amber-800 dark:text-amber-300">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>Actionable Items ({brief.actionableItems.length})</span>
            </div>
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Review &amp; approve from Approval Queue
            </span>
          </div>
          <div className="space-y-2">
            {brief.actionableItems.map((item) => (
              <div
                key={item.id}
                data-testid={`trace-actionable-${item.id}`}
                className={`rounded-xl border bg-slate-50 dark:bg-slate-950 p-3.5 space-y-1.5 ${actionableAccentClass(item)}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <StatusBadge
                      label={item.badgeLabel}
                      variant={actionableBadgeVariant(item)}
                    />
                    <span className="text-xs sm:text-[13px] font-bold text-slate-900 dark:text-slate-100">
                      {item.title}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {item.targetAsset && (
                      <span className="px-2 py-0.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 font-mono text-[10px] font-semibold text-slate-700 dark:text-slate-300">
                        {item.targetAsset}
                      </span>
                    )}
                    {item.actionCode && (
                      <code className="px-2 py-0.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 font-mono text-[10px] font-semibold text-[var(--color-brand-text)]">
                        {item.actionCode}
                      </code>
                    )}
                  </div>
                </div>
                <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                  {item.description}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Read-Only Checks Performed */}
      {brief.checksPerformed.length > 0 && (
        <details className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 group">
          <summary className="text-[11px] font-mono font-semibold text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer select-none flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5">
              <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
              <span>Checks Performed ({brief.checksPerformed.length})</span>
            </span>
            <span className="text-[10px] uppercase tracking-wider text-slate-500">
              Read-only telemetry
            </span>
          </summary>
          <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-2">
            {brief.checksPerformed.map((chk, idx) => (
              <div
                key={`${chk.tool}-${idx}`}
                className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 px-2.5 py-2 text-[11px] space-y-0.5"
              >
                <div className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                  {chk.label}
                </div>
                <div className="text-slate-600 dark:text-slate-400 leading-snug">
                  {chk.summary}
                </div>
              </div>
            ))}
          </div>
        </details>
      )}
    </section>
  );
};

interface OttoTraceInspectorDrawerProps {
  traceRunId: string | null;
  isOpen: boolean;
  onClose: () => void;
}

export function stepBadgeVariant(status: string): 'success' | 'danger' | 'warning' | 'info' | 'neutral' {
  const s = status.toUpperCase();
  if (s === 'OK' || s === 'COMPLETED') return 'success';
  if (s === 'FAILED' || s === 'BLOCKED') return 'danger';
  if (s === 'ABORTED' || s === 'DEFERRED' || s === 'WARN') return 'warning';
  if (s === 'RUNNING') return 'info';
  return 'neutral';
}

function stepIcon(stepType: string) {
  switch (stepType.toUpperCase()) {
    case 'LLM_THINKING':
      return <BrainCircuit className="w-4 h-4 text-[var(--color-accent-text)] shrink-0" />;
    case 'POLICY_CHECK':
      return <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />;
    case 'TOOL_CALL':
      return <Wrench className="w-4 h-4 text-[var(--color-brand-text)] shrink-0" />;
    default:
      return <Terminal className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />;
  }
}

export const OttoTraceInspectorDrawer: React.FC<OttoTraceInspectorDrawerProps> = ({
  traceRunId,
  isOpen,
  onClose,
}) => {
  const [detail, setDetail] = useState<OttoTraceDetailDto | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [copiedMode, setCopiedMode] = useState<'md' | 'json' | null>(null);
  const [handoffSent, setHandoffSent] = useState(false);
  const [sendingHandoff, setSendingHandoff] = useState(false);
  const [verbosity, setVerbosity] = useState<'detailed' | 'verbose'>('detailed');

  useEffect(() => {
    if (!isOpen || !traceRunId) return;
    let active = true;
    setIsLoading(true);
    setErrorText(null);
    void invoke<OttoTraceDetailDto | null>('get_otto_trace_detail', { traceRunId })
      .then((res) => {
        if (!active) return;
        setDetail(res);
        if (!res) setErrorText(`Trace run '${traceRunId}' was not found in sre.sqlite.`);
      })
      .catch((err) => {
        if (!active) return;
        setErrorText(String(err));
      })
      .finally(() => {
        if (active) setIsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [isOpen, traceRunId]);

  if (!isOpen || !traceRunId) return null;

  const handleCopyBundle = async (format: 'md' | 'json') => {
    try {
      const bundle = await invoke<OttoTraceDebugBundleDto>('export_otto_trace_bundle', {
        traceRunId,
      });
      const content = format === 'md' ? bundle.markdown : bundle.json;
      await navigator.clipboard.writeText(content);
      setCopiedMode(format);
      setTimeout(() => setCopiedMode(null), 2000);
    } catch (err) {
      setErrorText(`Failed to copy debug bundle: ${String(err)}`);
    }
  };

  const handleSendToAntigravityMcp = async () => {
    setSendingHandoff(true);
    try {
      await invoke('create_otto_handoff_from_proposal', {
        proposalId: null,
        traceRunId,
        appSlug: detail?.run.assetSlug || 'fleet',
        category: detail?.run.domain || 'INCIDENT_RCA',
        summary: detail?.run.outcomeSummary || `Operator trace handoff (${traceRunId})`,
      });
      setHandoffSent(true);
      setTimeout(() => setHandoffSent(false), 3000);
    } catch (err) {
      setErrorText(`Failed to publish Antigravity MCP handoff: ${String(err)}`);
    } finally {
      setSendingHandoff(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-[85] bg-slate-900/80 backdrop-blur-sm flex justify-end"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Otto Verbose Trace & Deep-Thinking Inspector"
    >
      <div
        className="w-full max-w-3xl h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Solid M3 Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 bg-white dark:bg-slate-900 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <OttoIcon className="w-7 h-7" title="Otto Trace Inspector" />
            <div className="min-w-0">
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 truncate">
                Otto Verbose Execution Trace &amp; Deep-Thinking Rundown
              </h2>
              <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                {traceRunId}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={sendingHandoff}
              onClick={() => void handleSendToAntigravityMcp()}
              className="btn-tonal text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              title="Publish scrubbed trace & deep-thinking bundle to sre_agent_handoffs for Antigravity IDE"
            >
              {handoffSent ? (
                <Check className="w-3.5 h-3.5 text-emerald-500" />
              ) : (
                <Send className="w-3.5 h-3.5" />
              )}
              <span>{handoffSent ? 'Published to MCP' : sendingHandoff ? 'Publishing...' : 'Send to Antigravity MCP'}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCopyBundle('md')}
              className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              title="Copy scrubbed Markdown debug bundle for Antigravity or issue reports"
            >
              {copiedMode === 'md' ? (
                <Check className="w-3.5 h-3.5 text-emerald-500" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedMode === 'md' ? 'Copied MD' : 'Copy Debug MD'}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCopyBundle('json')}
              className="btn-ghost text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              title="Copy scrubbed JSON trace payload"
            >
              {copiedMode === 'json' ? (
                <Check className="w-3.5 h-3.5 text-emerald-500" />
              ) : (
                <FileCode2 className="w-3.5 h-3.5" />
              )}
              <span>{copiedMode === 'json' ? 'Copied JSON' : 'JSON'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Trace Inspector"
              className="p-2 rounded-xl text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {isLoading ? (
            <div className="p-8 text-center text-xs font-mono text-slate-500 dark:text-slate-400">
              Loading trace steps &amp; Deep-Thinking rundown...
            </div>
          ) : errorText ? (
            <div className="p-4 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-500/40 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>{errorText}</span>
            </div>
          ) : detail ? (
            <>
              {/* Plain-English Summary & Actionable Callouts (Primary View) */}
              <OttoTraceBriefCard brief={extractPlainEnglishTraceBrief(detail)} />

              {/* Run Summary KPI Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 tabular-nums">
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                    State / Trigger
                  </div>
                  <div className="mt-1 flex items-center gap-1.5">
                    <StatusBadge
                      label={detail.run.finalState}
                      variant={stepBadgeVariant(detail.run.finalState)}
                    />
                    <span className="text-[11px] font-mono text-slate-600 dark:text-slate-300">
                      {detail.run.triggerKind}
                    </span>
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                    Model &amp; Thinking
                  </div>
                  <div className="mt-1 text-xs font-mono font-bold text-slate-900 dark:text-slate-100 truncate">
                    {detail.run.modelUsed || 'Deterministic'}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    level: {detail.run.thinkingLevel || 'n/a'}
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                    Token Breakdown
                  </div>
                  <div className="mt-1 text-xs font-mono font-bold text-slate-900 dark:text-slate-100">
                    {detail.run.inputTokens.toLocaleString()} in · {detail.run.outputTokens.toLocaleString()} out
                  </div>
                  <div className="text-[11px] font-mono text-[var(--color-accent-text)] font-semibold">
                    {detail.run.thoughtTokens.toLocaleString()} thought tokens
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                    Wall Duration
                  </div>
                  <div className="mt-1 text-xs font-mono font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5 text-slate-400" />
                    <span>{(detail.run.durationMs / 1000).toFixed(2)}s</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                    {formatLocalDateTime(detail.run.startedAt)}
                  </div>
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                <div className="font-mono text-[10px] uppercase text-slate-500 dark:text-slate-400">
                  Outcome Summary
                </div>
                <p className="text-slate-800 dark:text-slate-200 font-medium">
                  {detail.run.outcomeSummary || 'Completed'}
                </p>
                {detail.run.errorText && (
                  <p className="text-rose-700 dark:text-rose-300 font-mono text-[11px]">
                    Error: {detail.run.errorText}
                  </p>
                )}
              </div>

              {/* Chronological Step Timeline */}
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                    Execution Timeline ({detail.steps.length} steps)
                  </h3>
                  <SegmentedControl<'detailed' | 'verbose'>
                    activeVariant="brand"
                    size="sm"
                    value={verbosity}
                    onChange={setVerbosity}
                    options={[
                      { value: 'detailed', label: 'Detailed' },
                      { value: 'verbose', label: 'Verbose JSON' },
                    ]}
                  />
                </div>

                {detail.steps.map((step) => {
                  const presented = normalizeTraceStepPresentation({
                    stepType: step.stepType,
                    title: step.title,
                    detail: step.thinkingSummaryMd,
                    payloadJson: step.structuredPayloadJson,
                  });
                  return (
                    <div
                      key={step.id}
                      className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3 shadow-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="w-6 h-6 rounded-full bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-[11px] font-mono font-bold flex items-center justify-center tabular-nums text-slate-700 dark:text-slate-300 shrink-0">
                            {step.stepIndex + 1}
                          </span>
                          {stepIcon(step.stepType)}
                          <span className="text-xs font-bold text-slate-900 dark:text-slate-100 break-words">
                            {presented.headline}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 tabular-nums">
                          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            {step.stepType} · {step.durationMs}ms
                          </span>
                          <StatusBadge label={step.status} variant={stepBadgeVariant(step.status)} />
                        </div>
                      </div>

                      {presented.evidence.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          {presented.evidence.map((kv, kvIdx) => (
                            <span
                              key={`${step.id}-kv-${kvIdx}`}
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

                      {step.thinkingSummaryMd && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-mono font-semibold text-[var(--color-accent-text)] flex items-center gap-1.5">
                            <BrainCircuit className="w-3.5 h-3.5" />
                            <span>Native Gemini Deep-Thinking Rundown (Scrubbed)</span>
                          </div>
                          <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono max-h-80 overflow-y-auto">
                            <OttoMarkdownRenderer
                              markdown={step.thinkingSummaryMd}
                              variant="thinking"
                            />
                          </div>
                        </div>
                      )}

                      {presented.prettyPayload && (
                        <details className="group" open={verbosity === 'verbose'}>
                          <summary className="text-[11px] font-mono text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer select-none">
                            Inspect Structured Step Payload (JSON)
                          </summary>
                          <pre className="mt-2 p-3 rounded-xl bg-slate-50 dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-emerald-900 dark:text-emerald-400 font-mono text-xs overflow-x-auto max-h-64 overflow-y-auto">
                            {presented.prettyPayload}
                          </pre>
                        </details>
                      )}
                    </div>
                  );
                })}
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
};
