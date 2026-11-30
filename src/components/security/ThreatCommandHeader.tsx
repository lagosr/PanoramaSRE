import React from 'react';
import { SegmentedControl, StatusBadge } from '@lagosr/panorama-ui-kit';
import {
  AlertTriangle,
  BrainCircuit,
  Check,
  Clock,
  Lock,
  RefreshCw,
  ShieldAlert,
  Sliders,
  Terminal,
} from 'lucide-react';
import { CustomSelect } from '../ui/CustomSelect';
import { formatLocalDateTime, formatRelativeTime } from '../../lib/formatters';
import { collectorStatusToBadgeVariant } from '../../lib/threat-utils';
import type { ActionableSecuritySummary } from '../../lib/threat-actionability';
import type {
  CollectorStatuses,
  IdentityTelemetryHealthDto,
  PublicEdgeHygieneSummaryDto,
  ThreatAuditRunRow,
  ThreatIntelSettingsViewDto,
} from '../../lib/types';
import {
  AUDIT_PIPELINE_STEPS,
  isCollectorNominal,
  stageToStepIndex,
  tier2ModelShortLabel,
  type ThreatAuditProgressUiState,
  type ThreatSubViewTab,
} from './ThreatSharedHelpers';

interface ThreatCommandHeaderProps {
  activeRun: ThreatAuditRunRow | null;
  runs: ThreatAuditRunRow[];
  settings: ThreatIntelSettingsViewDto | null;
  collectorStatuses: CollectorStatuses;
  identityTelemetryHealth: IdentityTelemetryHealthDto | null;
  publicEdgeSummary: PublicEdgeHygieneSummaryDto | null;
  actionableSummary: ActionableSecuritySummary;
  pendingQuarantinedCount: number;
  allowlistCount: number;
  subView: ThreatSubViewTab;
  onChangeSubView: (tab: ThreatSubViewTab) => void;
  lookbackHours: string;
  onChangeLookbackHours: (hours: string) => void;
  isRunningAudit: boolean;
  auditElapsedSec: number;
  auditProgress?: ThreatAuditProgressUiState | null;
  onRunAuditNow: (windowHours: number, forceCarbon?: boolean) => Promise<void>;
  onEscalateRunToCarbon: (runId: string) => Promise<void>;
  onSelectRunId: (runId: string) => Promise<void>;
  onNavigateToSettings: () => void;
  onScrollToSecurityStream: () => void;
}

export const ThreatCommandHeader: React.FC<ThreatCommandHeaderProps> = ({
  activeRun,
  runs,
  settings,
  collectorStatuses,
  identityTelemetryHealth,
  publicEdgeSummary,
  actionableSummary,
  pendingQuarantinedCount,
  allowlistCount,
  subView,
  onChangeSubView,
  lookbackHours,
  onChangeLookbackHours,
  isRunningAudit,
  auditElapsedSec,
  auditProgress = null,
  onRunAuditNow,
  onEscalateRunToCarbon,
  onSelectRunId,
  onNavigateToSettings,
  onScrollToSecurityStream,
}) => {
  const windowHrsNum = Number.parseInt(lookbackHours, 10) || 6;
  const dailyCarbonCap = settings?.preferences.dailyCarbonCap ?? 6;
  const carbonUsed24h = settings?.carbonUsedLast24h ?? 0;
  const activeStepIdx = stageToStepIndex(auditProgress?.stage);
  const tier2Short = tier2ModelShortLabel(settings?.preferences.tier2Model);

  const collectorEntries = [
    { key: 'cloudflare', label: 'Cloudflare', status: collectorStatuses.cloudflare },
    { key: 'unifi', label: 'UniFi', status: collectorStatuses.unifi },
    { key: 'wshAuth', label: 'WSH / Auth', status: collectorStatuses.wshAuth },
  ];
  const degradedCollectors = collectorEntries.filter((c) => !isCollectorNominal(c.status));
  const nominalCollectorCount = collectorEntries.length - degradedCollectors.length;

  const triggerLabel = activeRun
    ? activeRun.triggerSource.charAt(0).toUpperCase() + activeRun.triggerSource.slice(1).toLowerCase()
    : '';

  // Single authoritative top status pill (zero competing status badges)
  const renderPrimaryStatusPill = () => {
    if (!activeRun) {
      return <StatusBadge label="No Audit Run Yet" variant="neutral" />;
    }
    if (actionableSummary.totalActionable > 0) {
      return (
        <StatusBadge
          label={`Action Required: ${actionableSummary.totalActionable}`}
          variant="danger"
          pulse={
            activeRun.overallSeverity === 'HIGH' || activeRun.overallSeverity === 'CRITICAL'
          }
        />
      );
    }
    if (pendingQuarantinedCount > 0) {
      return (
        <StatusBadge
          label={`${pendingQuarantinedCount} Quarantine Pending`}
          variant="warning"
        />
      );
    }
    return <StatusBadge label="All Clear" variant="success" />;
  };

  return (
    <div
      data-testid="threat-command-header"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 sm:p-5 shadow-sm space-y-3"
    >
      {/* Row 1: Title + Single Authoritative Posture Pill + Compact Action Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-xl bg-[var(--color-brand-subtle)] text-[var(--color-brand-text)] border border-[var(--color-brand-ring)] flex items-center justify-center shrink-0">
            <ShieldAlert className="w-4 h-4" />
          </div>
          <h1 className="text-lg font-bold text-slate-900 dark:text-slate-100 tracking-tight">
            Threat &amp; Zero Trust
          </h1>
          {renderPrimaryStatusPill()}
        </div>

        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <div className="min-w-[152px] w-40">
            <CustomSelect
              value={lookbackHours}
              onChange={onChangeLookbackHours}
              options={[
                { value: '6', label: 'Last 6 hours' },
                { value: '24', label: 'Last 24 hours' },
                { value: '168', label: 'Last 7 days' },
              ]}
            />
          </div>

          <button
            type="button"
            onClick={() => void onRunAuditNow(windowHrsNum, false)}
            disabled={isRunningAudit}
            className="btn-primary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRunningAudit ? 'animate-spin' : ''}`} />
            <span>{isRunningAudit ? `Auditing (${auditElapsedSec}s)...` : 'Run Audit'}</span>
          </button>

          <button
            type="button"
            onClick={() =>
              activeRun
                ? void onEscalateRunToCarbon(activeRun.id)
                : void onRunAuditNow(windowHrsNum, true)
            }
            disabled={isRunningAudit}
            className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
            title={`Run 72h deep forensic escalation with Gemini 4 ${tier2Short} (24h auto usage: ${carbonUsed24h} / ${dailyCarbonCap === 0 ? '∞' : dailyCarbonCap})`}
          >
            <BrainCircuit className="w-3.5 h-3.5" />
            <span>Deep Investigate ({tier2Short})</span>
          </button>

          <button
            type="button"
            onClick={onNavigateToSettings}
            className="btn-ghost text-xs min-w-[40px] min-h-[40px] px-2.5 flex items-center justify-center whitespace-nowrap flex-shrink-0"
            aria-label="Open Threat & AI Settings"
            title="Configure & test Cloudflare, Gemini 4, UniFi, and WSH connections"
          >
            <Sliders className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Row 2: Quiet 1-Line Run Metadata + Telemetry Health + Compact Run History Selector */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5 pt-2 border-t border-slate-200/80 dark:border-slate-800/80 tabular-nums">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 text-xs font-mono text-slate-600 dark:text-slate-400 min-w-0">
          {activeRun && (
            <span
              className="inline-flex items-center gap-1.5"
              title={`Completed: ${formatLocalDateTime(activeRun.completedAt || activeRun.startedAt)} · Status: ${activeRun.status}`}
            >
              <Clock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                {formatRelativeTime(activeRun.completedAt || activeRun.startedAt)}
              </span>
              <span className="text-slate-400">·</span>
              <span>
                {triggerLabel} ({activeRun.windowHours}h)
              </span>
            </span>
          )}

          {/* Collectors: Quiet single indicator when 3/3 OK; explicit badges ONLY when degraded */}
          {degradedCollectors.length === 0 ? (
            <span
              className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-400"
              title={`Cloudflare: ${collectorStatuses.cloudflare} · UniFi: ${collectorStatuses.unifi} · WSH/Auth: ${collectorStatuses.wshAuth} · Deep Escalations (24h): ${carbonUsed24h}/${dailyCarbonCap === 0 ? '∞' : dailyCarbonCap}`}
            >
              <span className="text-slate-300 dark:text-slate-700">|</span>
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 inline-block" />
              <span>
                Collectors: {nominalCollectorCount}/{collectorEntries.length} OK
              </span>
            </span>
          ) : (
            <div className="inline-flex flex-wrap items-center gap-1.5">
              <span className="text-slate-300 dark:text-slate-700">|</span>
              {degradedCollectors.map((c) => (
                <StatusBadge
                  key={c.key}
                  label={`${c.label}: ${c.status}`}
                  variant={collectorStatusToBadgeVariant(c.status)}
                />
              ))}
            </div>
          )}

          {/* Fail-explicit Identity Telemetry Health provenance chip */}
          {identityTelemetryHealth && (
            <div
              className="inline-flex items-center gap-1.5"
              title={
                identityTelemetryHealth.degradedReasons.length > 0
                  ? identityTelemetryHealth.degradedReasons.join(' | ')
                  : `CF Policies: OK · CF Access Logs: ${identityTelemetryHealth.cfAccessLogsOk ? 'OK' : 'Cached'} · PanoramaAuth: OK · 30d Cache: ${identityTelemetryHealth.cachedSessionProofsCount}`
              }
            >
              <span className="text-slate-300 dark:text-slate-700">|</span>
              <StatusBadge
                label={
                  identityTelemetryHealth.status === 'FULL_RAY_PROOF'
                    ? 'CF-Ray Origin Proof ✓'
                    : identityTelemetryHealth.status === 'TELEMETRY_PARTIAL'
                    ? 'Telemetry Partial'
                    : 'Identity Telemetry OK'
                }
                variant={
                  identityTelemetryHealth.status === 'TELEMETRY_PARTIAL' ? 'warning' : 'success'
                }
              />
              {identityTelemetryHealth.cachedSessionProofsCount > 0 && (
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  30d cache: {identityTelemetryHealth.cachedSessionProofsCount}
                </span>
              )}
            </div>
          )}
        </div>

        {activeRun && runs.length > 0 && (
          <div className="w-full lg:w-72 shrink-0">
            <CustomSelect
              value={activeRun.id}
              onChange={(runId) => {
                if (runId) void onSelectRunId(runId);
              }}
              options={runs.map((r) => ({
                value: r.id,
                label: `${formatLocalDateTime(r.completedAt || r.startedAt)} • ${r.overallSeverity}`,
                description: `${r.triggerSource} (${r.windowHours}h) • ${r.status} — ${r.intrusionVerdict}`,
              }))}
            />
          </div>
        )}
      </div>

      {/* Conditional: Live Audit Progress Feedback Banner */}
      {isRunningAudit && (
        <div className="rounded-xl border border-[var(--color-brand-ring)] bg-slate-50 dark:bg-slate-950 p-3.5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <RefreshCw className="w-4 h-4 animate-spin text-[var(--color-brand-text)] shrink-0" />
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                {auditProgress?.label || 'Running 360° Security Audit'}
              </span>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 tabular-nums">
                Elapsed: {auditElapsedSec}s
              </span>
            </div>

            <button
              type="button"
              onClick={onScrollToSecurityStream}
              className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Watch Raw Stream ▴</span>
            </button>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-2">
            {AUDIT_PIPELINE_STEPS.map((step, idx) => {
              const isDone = idx < activeStepIdx;
              const isCurrent = idx === activeStepIdx;
              return (
                <div
                  key={step.key}
                  className={`px-3 py-1.5 rounded-lg border text-[11px] font-mono flex items-center justify-between gap-1.5 ${
                    isDone
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-800 dark:text-emerald-300'
                      : isCurrent
                      ? 'bg-white dark:bg-slate-900 border-[var(--color-brand)] text-slate-900 dark:text-slate-100 font-semibold'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-500'
                  }`}
                >
                  <span className="truncate">{step.label}</span>
                  {isDone && <Check className="w-3 h-3 shrink-0" />}
                  {isCurrent && <RefreshCw className="w-3 h-3 animate-spin shrink-0" />}
                </div>
              );
            })}
          </div>

          <div className="text-xs font-mono text-slate-700 dark:text-slate-300 break-words">
            {auditProgress?.message ||
              'Collecting Cloudflare Perimeter, UniFi CloudKey, and WSH SSH telemetry...'}
          </div>
        </div>
      )}

      {/* Conditional: Degraded / Error Notice */}
      {activeRun?.errorMessage && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-800 dark:text-amber-300">
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="space-y-0.5 min-w-0">
              <div className="font-semibold">
                {actionableSummary.isAiOnlyDegraded
                  ? 'Stage 2 AI Timed Out — Deterministic Stage 0 & Collectors Intact'
                  : `Degraded Mode (${activeRun.status}) — Deterministic Stage 0 Findings Preserved`}
              </div>
              <div className="font-mono text-[11px] break-words">{activeRun.errorMessage}</div>
            </div>
          </div>
          {actionableSummary.isAiOnlyDegraded && (
            <button
              type="button"
              onClick={() => void onEscalateRunToCarbon(activeRun.id)}
              disabled={isRunningAudit}
              className="btn-secondary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRunningAudit ? 'animate-spin' : ''}`} />
              <span>Retry {tier2Short}</span>
            </button>
          )}
        </div>
      )}

      {/* Conditional: First-Run Setup Prompt */}
      {(!settings?.cfConfigured || !settings?.geminiConfigured) && !activeRun && (
        <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs">
          <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
            <Lock className="w-4 h-4 text-[var(--color-brand-text)] shrink-0" />
            <span>
              Verify your Cloudflare, Gemini 4, UniFi, and WSH connections in Settings to begin autonomous 6-hour 360° audits.
            </span>
          </div>
          <button
            type="button"
            onClick={onNavigateToSettings}
            className="btn-tonal text-xs whitespace-nowrap flex-shrink-0"
          >
            Open Settings &amp; Test Connections
          </button>
        </div>
      )}

      {/* Row 3: Domain-Separated 5-Tab Switcher */}
      <div className="pt-0.5">
        <SegmentedControl<ThreatSubViewTab>
          activeVariant="brand"
          value={subView}
          onChange={onChangeSubView}
          options={[
            { value: 'overview', label: 'Triage & Brief' },
            {
              value: 'external',
              label: 'External (CF)',
              badge:
                actionableSummary.externalCount > 0 ? (
                  <span className="tabular-nums font-mono">{actionableSummary.externalCount}</span>
                ) : undefined,
            },
            {
              value: 'internal',
              label: 'Internal (LAN & WSH)',
              badge:
                actionableSummary.internalCount > 0 ? (
                  <span className="tabular-nums font-mono">{actionableSummary.internalCount}</span>
                ) : undefined,
            },
            {
              value: 'public_edge',
              label: 'Public Edge (Parakith)',
              badge:
                (publicEdgeSummary?.abuseFlags?.length ?? 0) > 0 ? (
                  <span className="tabular-nums font-mono text-amber-600 dark:text-amber-300 font-bold">
                    {publicEdgeSummary!.abuseFlags.length}
                  </span>
                ) : undefined,
            },
            {
              value: 'allowlist',
              label: 'Allowlist',
              badge:
                pendingQuarantinedCount > 0 ? (
                  <span className="tabular-nums font-mono text-amber-600 dark:text-amber-300 font-bold">
                    {pendingQuarantinedCount}Q
                  </span>
                ) : allowlistCount > 0 ? (
                  <span className="tabular-nums font-mono">{allowlistCount}</span>
                ) : undefined,
            },
          ]}
        />
      </div>
    </div>
  );
};
