import React, { useEffect, useState } from 'react';
import { StatusBadge } from '@lagosr/panorama-ui-kit';
import {
  ArrowRight,
  BrainCircuit,
  ChevronDown,
  ChevronRight,
  Globe,
  Lock,
  Shield,
  Wifi,
} from 'lucide-react';
import { OttoIcon } from '../agent/OttoAvatar';
import { verdictToBadgeVariant } from '../../lib/threat-utils';
import type { ActionableSecuritySummary } from '../../lib/threat-actionability';
import type { WafActionEvaluation } from '../../lib/waf-coverage';
import type { RecommendedActionDisposition } from '../../lib/recommended-action-triage';
import type {
  CfZoneSummary,
  GeminiActionDto,
  GeminiBriefDto,
  InternalNetworkSummary,
  OttoContextSeed,
  PublicEdgeHygieneSummaryDto,
  ThreatAuditRunRow,
  ZeroTrustSummary,
} from '../../lib/types';
import { formatRunDuration, type ThreatSubViewTab } from './ThreatSharedHelpers';

interface OverviewActionVisibleItem {
  action: GeminiActionDto;
  coverage: WafActionEvaluation | null;
}

interface OverviewActionHiddenItem {
  action: GeminiActionDto;
  coverage: WafActionEvaluation | null;
  disposition: RecommendedActionDisposition;
  key: string;
}

interface ThreatTriageBriefTabProps {
  activeRun: ThreatAuditRunRow | null;
  panoramaZone: CfZoneSummary | null;
  totalOrigin200Breaches: number;
  privateWafHits: number;
  trackedActorsCount: number;
  zeroTrustSummary: ZeroTrustSummary;
  healthyTunnelsCount: number;
  internalSummary: InternalNetworkSummary;
  trustedLanCount: number;
  totalLanCount: number;
  siemStateLabel: string;
  hardeningPassingCount: number;
  hardeningTotalCount: number;
  securityViolationCount: number;
  publicEdgeSummary: PublicEdgeHygieneSummaryDto | null;
  actionableSummary: ActionableSecuritySummary;
  geminiBrief: GeminiBriefDto | null;
  escalationReasons: string[];
  overviewActionsState: {
    visible: OverviewActionVisibleItem[];
    hidden: OverviewActionHiddenItem[];
    suppressedCount: number;
  };
  renderActionRow: (
    act: GeminiActionDto,
    idx: number,
    prefix: string,
    wafCoverage?: WafActionEvaluation | null,
    hiddenState?: { disposition: RecommendedActionDisposition; key: string }
  ) => React.ReactNode;
  onNavigateTab: (tab: ThreatSubViewTab) => void;
  onOpenDefensePlans?: () => void;
  onAskOtto?: (seed: OttoContextSeed) => void;
}

function isPriorityAction(priority: string | undefined): boolean {
  const p = (priority || '').trim().toUpperCase();
  return p === 'IMMEDIATE' || p === 'SOON';
}

export const ThreatTriageBriefTab: React.FC<ThreatTriageBriefTabProps> = ({
  activeRun,
  panoramaZone,
  totalOrigin200Breaches,
  privateWafHits,
  trackedActorsCount,
  zeroTrustSummary,
  healthyTunnelsCount,
  internalSummary,
  trustedLanCount,
  totalLanCount,
  siemStateLabel,
  hardeningPassingCount,
  hardeningTotalCount,
  securityViolationCount,
  publicEdgeSummary,
  actionableSummary,
  geminiBrief,
  escalationReasons,
  overviewActionsState,
  renderActionRow,
  onNavigateTab,
  onOpenDefensePlans,
  onAskOtto,
}) => {
  const [showFamilyEmails, setShowFamilyEmails] = useState<boolean>(false);
  const [showDomainAssessments, setShowDomainAssessments] = useState<boolean>(false);
  const [showAdvisories, setShowAdvisories] = useState<boolean>(false);

  // Always reset background domain assessments to collapsed when switching runs
  // so focus stays on actionable threats and immediate/soon actions.
  useEffect(() => {
    setShowDomainAssessments(false);
  }, [activeRun?.id]);

  const verifiedSessions = zeroTrustSummary.verifiedFamilySessions ?? [];
  const uniqueFamilyEmails = Array.from(
    new Set(verifiedSessions.map((s) => s.email).filter(Boolean))
  );

  // Split AI recommendations: high-priority (IMMEDIATE / SOON) stay visible inside Zone 3;
  // low-priority (MONITOR / informational) + snoozed/dismissed tuck cleanly into a collapsible drawer.
  const priorityActions = overviewActionsState.visible.filter((i) =>
    isPriorityAction(i.action.priority)
  );
  const lowPriorityActions = overviewActionsState.visible.filter(
    (i) => !isPriorityAction(i.action.priority)
  );
  const advisoryDrawerTotal = lowPriorityActions.length + overviewActionsState.hidden.length;

  const hasDomainAssessments = Boolean(
    geminiBrief?.zeroTrustAssessment || geminiBrief?.internalNetworkAssessment
  );
  const runDur = activeRun ? formatRunDuration(activeRun.startedAt, activeRun.completedAt) : null;

  // Passive Public Edge (Track 2) chip status — turns amber strictly on SEVERE_ABUSE
  const publicEdgeAbuseFlags = publicEdgeSummary?.abuseFlags ?? [];
  const severePublicEdgeFlagsCount = publicEdgeAbuseFlags.filter(
    (f) => (f.severity || '').trim().toUpperCase() === 'SEVERE'
  ).length;
  const publicEdgeIsSevere =
    publicEdgeSummary?.overallStatus === 'SEVERE_ABUSE' || severePublicEdgeFlagsCount > 0;
  const publicEdgeLabel = !publicEdgeSummary
    ? 'Awaiting Audit'
    : publicEdgeIsSevere
    ? `${severePublicEdgeFlagsCount || publicEdgeAbuseFlags.length} Abuse Alert${
        (severePublicEdgeFlagsCount || publicEdgeAbuseFlags.length) === 1 ? '' : 's'
      }`
    : publicEdgeSummary.overallStatus === 'ADVISORY'
    ? 'Advisory'
    : 'Clean';

  const hasActiveRogueClient = actionableSummary.actionableInternalFindings.some(
    (f) => f.ruleId === 'UNIFI_ROGUE_LAN_CLIENT'
  );

  return (
    <div className="space-y-5">
      {/* =================================================================== */}
      {/* ZONE 2: LIVE SECURITY POSTURE (3 Clean Clickable Status Tiles)      */}
      {/* =================================================================== */}
      <section aria-label="Live Security Posture" className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <h2 className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Live Security Posture · Private Perimeter &amp; Internal
          </h2>

          {/* Passive Track-2 Public Edge Status Chip (isolated from Private Perimeter metrics) */}
          <button
            type="button"
            data-testid="triage-public-edge-chip"
            onClick={() => onNavigateTab('public_edge')}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono border transition-colors cursor-pointer whitespace-nowrap ${
              publicEdgeIsSevere
                ? 'bg-amber-500/10 border-amber-500/40 text-amber-800 dark:text-amber-300 font-semibold hover:border-amber-500'
                : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:border-[var(--color-brand)] hover:text-slate-900 dark:hover:text-slate-100'
            }`}
            title="Track 2 Public Edge (Cloudflare Pages + D1) — isolated from Private/Internal intrusion posture"
          >
            <Globe className="w-3 h-3 shrink-0" />
            <span>Public Edge (parakith.com):</span>
            <span
              className={
                publicEdgeIsSevere
                  ? 'text-amber-700 dark:text-amber-300 font-bold'
                  : publicEdgeSummary
                  ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                  : ''
              }
            >
              {publicEdgeLabel}
            </span>
            <ArrowRight className="w-3 h-3 shrink-0 opacity-75" />
          </button>
        </div>

        <div
          data-testid="threat-live-posture-strip"
          className="grid grid-cols-1 md:grid-cols-3 gap-3.5 tabular-nums"
        >
          {/* Tile 1: Private Perimeter (strictly panoramadr.com — zero parakith.com mixing) */}
          <button
            type="button"
            onClick={() => onNavigateTab('external')}
            className={`text-left p-4 rounded-2xl bg-white dark:bg-slate-900 border shadow-sm space-y-2 transition-colors cursor-pointer ${
              totalOrigin200Breaches > 0
                ? 'border-rose-500/50 hover:border-rose-500'
                : 'border-slate-200 dark:border-slate-800 hover:border-[var(--color-brand)]'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                Private Perimeter
              </span>
              <StatusBadge
                label={
                  totalOrigin200Breaches > 0
                    ? `${totalOrigin200Breaches} Origin 200s`
                    : '0 Origin Breaches'
                }
                variant={totalOrigin200Breaches > 0 ? 'danger' : 'success'}
              />
            </div>

            <div className="flex items-baseline justify-between gap-2">
              <div className="text-xl font-bold text-slate-900 dark:text-slate-100">
                {(panoramaZone?.totalRequests ?? 0).toLocaleString()}{' '}
                <span className="text-xs font-normal text-slate-500">reqs (panoramadr)</span>
              </div>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            </div>

            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
              WAF Blocked: {privateWafHits.toLocaleString()} · Tracked Scanners: {trackedActorsCount}
            </div>
          </button>

          {/* Tile 2: Zero Trust & Identity */}
          <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-sm space-y-2">
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => onNavigateTab('allowlist')}
                className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 hover:text-[var(--color-brand-text)] flex items-center gap-1.5 cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                Zero Trust &amp; Identity
              </button>
              <StatusBadge
                label={`${healthyTunnelsCount}/${zeroTrustSummary.tunnels.length} Tunnels`}
                variant={zeroTrustSummary.accessDenied > 0 ? 'warning' : 'success'}
              />
            </div>

            <div className="text-xl font-bold text-slate-900 dark:text-slate-100">
              {zeroTrustSummary.accessAllowed}
              <span className="text-xs font-normal text-slate-400"> / </span>
              <span
                className={
                  zeroTrustSummary.accessDenied > 0 ? 'text-amber-600 dark:text-amber-400' : ''
                }
              >
                {zeroTrustSummary.accessDenied}
              </span>{' '}
              <span className="text-xs font-normal text-slate-500">allow / deny</span>
            </div>

            {verifiedSessions.length > 0 ? (
              <div className="space-y-1.5">
                <button
                  type="button"
                  onClick={() => setShowFamilyEmails((prev) => !prev)}
                  className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400 hover:underline flex items-center gap-1 cursor-pointer"
                >
                  {showFamilyEmails ? (
                    <ChevronDown className="w-3 h-3 shrink-0" />
                  ) : (
                    <ChevronRight className="w-3 h-3 shrink-0" />
                  )}
                  <span>
                    {verifiedSessions.length} Family Session
                    {verifiedSessions.length === 1 ? '' : 's'} Verified
                  </span>
                </button>
                {showFamilyEmails && uniqueFamilyEmails.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-0.5 text-[10px] font-mono text-emerald-800 dark:text-emerald-300">
                    {uniqueFamilyEmails.map((email) => (
                      <span
                        key={`zt-fam-${email}`}
                        className="px-1.5 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 truncate max-w-full"
                      >
                        {email}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
                {zeroTrustSummary.accessAppCount} Access app(s) · Mutations:{' '}
                {zeroTrustSummary.auditMutations}
              </div>
            )}
          </div>

          {/* Tile 3: Internal LAN & WSH */}
          <button
            type="button"
            onClick={() => onNavigateTab('internal')}
            className={`text-left p-4 rounded-2xl bg-white dark:bg-slate-900 border shadow-sm space-y-2 transition-colors cursor-pointer ${
              securityViolationCount > 0 || hasActiveRogueClient
                ? 'border-rose-500/50 hover:border-rose-500'
                : 'border-slate-200 dark:border-slate-800 hover:border-[var(--color-brand)]'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <Wifi className="w-3.5 h-3.5 text-[var(--color-brand-text)] shrink-0" />
                Internal LAN &amp; WSH
              </span>
              {hardeningTotalCount > 0 ? (
                <StatusBadge
                  label={
                    securityViolationCount > 0
                      ? `WSH ${securityViolationCount} FAIL`
                      : `WSH ${hardeningPassingCount}/${hardeningTotalCount} PASS`
                  }
                  variant={securityViolationCount > 0 ? 'danger' : 'success'}
                />
              ) : (
                <StatusBadge
                  label={`${trustedLanCount}/${totalLanCount} Trusted`}
                  variant={hasActiveRogueClient ? 'danger' : trustedLanCount > 0 ? 'success' : 'neutral'}
                />
              )}
            </div>

            <div className="flex items-baseline justify-between gap-2">
              <div className="text-xl font-bold text-slate-900 dark:text-slate-100">
                {internalSummary.unifiSiemCefEvents}{' '}
                <span className="text-xs font-normal text-slate-500">CEF events</span>
              </div>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            </div>

            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
              Auth: {internalSummary.panoramaAuthAnomalies} · SSH: {internalSummary.sshAnomalyCount} · SIEM:{' '}
              {siemStateLabel} · LAN: {trustedLanCount}/{totalLanCount}
            </div>
          </button>
        </div>
      </section>

      {/* =================================================================== */}
      {/* ZONE 3: AI SECURITY BRIEF (Progressive Disclosure)                  */}
      {/* =================================================================== */}
      {geminiBrief ? (
        <section
          aria-label="Gemini 4 Security Intelligence Brief"
          data-testid="threat-ai-brief-card"
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm space-y-4"
        >
          {/* Brief Header: Title + Single Verdict Pill + Ask Otto */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <BrainCircuit className="w-5 h-5 text-[var(--color-accent-text)] shrink-0" />
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Gemini 4 Security Brief
              </h2>
              {activeRun && (
                <StatusBadge
                  label={activeRun.intrusionVerdict.replace(/_/g, ' ')}
                  variant={verdictToBadgeVariant(activeRun.intrusionVerdict)}
                />
              )}
            </div>

            {onAskOtto && (
              <button
                type="button"
                onClick={() =>
                  onAskOtto({
                    kind: 'threat_finding',
                    entityId: activeRun?.id || 'latest',
                    originView: 'security',
                    title: `Security Audit Brief (${activeRun?.intrusionVerdict || 'Summary'})`,
                    severity: activeRun?.overallSeverity || 'LOW',
                    summary: geminiBrief.executiveSummary,
                    metadata: {
                      runId: activeRun?.id,
                      verdict: activeRun?.intrusionVerdict,
                      severity: activeRun?.overallSeverity,
                    },
                    starterPrompts: [
                      'Summarize whether anything from the latest 360° Threat Audit requires my attention today.',
                      'Explain any anomalies or false positives mentioned in the latest security brief.',
                    ],
                  })
                }
                className="btn-tonal text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
              >
                <OttoIcon className="w-3.5 h-3.5" />
                <span>Ask Otto</span>
              </button>
            )}
          </div>

          {/* Crisp Always-Visible Executive Summary */}
          <p className="text-sm leading-relaxed text-slate-800 dark:text-slate-200 max-w-5xl">
            {geminiBrief.executiveSummary}
          </p>

          {/* Uncovered High-Priority AI Recommendations (IMMEDIATE / SOON only) */}
          {priorityActions.length > 0 && (
            <div className="space-y-2.5 pt-3 border-t border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-mono font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 tabular-nums">
                  Recommended AI Actions ({priorityActions.length})
                </div>
                {overviewActionsState.suppressedCount > 0 && (
                  <StatusBadge
                    label={`${overviewActionsState.suppressedCount} covered by WAF`}
                    variant="success"
                  />
                )}
              </div>
              <div className="space-y-2.5">
                {priorityActions.map((item, idx) =>
                  renderActionRow(item.action, idx, 'ov-prio-act', item.coverage)
                )}
              </div>
            </div>
          )}

          {/* Progressive Disclosure 1: Detailed Domain Assessments (collapsed zippy by default) */}
          {hasDomainAssessments && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 overflow-hidden">
              <button
                type="button"
                data-testid="toggle-domain-assessments"
                aria-expanded={showDomainAssessments}
                onClick={() => setShowDomainAssessments((prev) => !prev)}
                className="w-full px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-left hover:bg-slate-100/70 dark:hover:bg-slate-900/70 transition-colors cursor-pointer"
              >
                <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  {showDomainAssessments ? (
                    <ChevronDown className="w-4 h-4 shrink-0 text-slate-500" />
                  ) : (
                    <ChevronRight className="w-4 h-4 shrink-0 text-slate-500" />
                  )}
                  <span>Detailed Domain Assessments (Zero Trust &amp; Internal LAN)</span>
                </span>
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  {showDomainAssessments ? 'Hide' : 'Expand'}
                </span>
              </button>

              {showDomainAssessments && (
                <div className="p-3.5 pt-3 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  {geminiBrief.zeroTrustAssessment && (
                    <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-1.5">
                      <div className="flex items-center justify-between gap-2 font-mono font-semibold text-slate-700 dark:text-slate-300">
                        <span>External: Zero Trust &amp; Access</span>
                        <StatusBadge label="Cloudflare" variant="info" />
                      </div>
                      <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                        {geminiBrief.zeroTrustAssessment}
                      </p>
                    </div>
                  )}
                  {geminiBrief.internalNetworkAssessment && (
                    <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-1.5">
                      <div className="flex items-center justify-between gap-2 font-mono font-semibold text-slate-700 dark:text-slate-300">
                        <span>Internal: UniFi LAN &amp; WSH Origin</span>
                        <StatusBadge label="UniFi / WSH" variant="accent" />
                      </div>
                      <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                        {geminiBrief.internalNetworkAssessment}
                      </p>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Progressive Disclosure 2: Low-Priority Advisories & Snoozed/Dismissed Actions (collapsed zippy) */}
          {(advisoryDrawerTotal > 0 || (priorityActions.length === 0 && overviewActionsState.suppressedCount > 0)) && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 overflow-hidden">
              <button
                type="button"
                data-testid="toggle-low-priority-advisories"
                aria-expanded={showAdvisories}
                onClick={() => setShowAdvisories((prev) => !prev)}
                className="w-full px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-left hover:bg-slate-100/70 dark:hover:bg-slate-900/70 transition-colors cursor-pointer tabular-nums"
              >
                <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  {showAdvisories ? (
                    <ChevronDown className="w-4 h-4 shrink-0 text-slate-500" />
                  ) : (
                    <ChevronRight className="w-4 h-4 shrink-0 text-slate-500" />
                  )}
                  <span>
                    Low-Priority Advisories &amp; Snoozed Actions ({advisoryDrawerTotal})
                  </span>
                </span>

                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  {lowPriorityActions.length > 0 && <span>{lowPriorityActions.length} Non-Urgent</span>}
                  {overviewActionsState.hidden.length > 0 && (
                    <span>{overviewActionsState.hidden.length} Snoozed/Dismissed</span>
                  )}
                  {overviewActionsState.suppressedCount > 0 && priorityActions.length === 0 && (
                    <StatusBadge
                      label={`${overviewActionsState.suppressedCount} covered by WAF`}
                      variant="success"
                    />
                  )}
                  <span className="text-[var(--color-brand-text)] font-semibold">
                    {showAdvisories ? 'Hide' : 'Expand'}
                  </span>
                </div>
              </button>

              {showAdvisories && (
                <div className="p-3.5 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                  {lowPriorityActions.length === 0 && overviewActionsState.hidden.length === 0 ? (
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      All suggested external actions are already covered by active Cloudflare WAF rules.
                    </div>
                  ) : (
                    <>
                      {lowPriorityActions.map((item, idx) =>
                        renderActionRow(item.action, idx, 'ov-adv-act', item.coverage)
                      )}
                      {overviewActionsState.hidden.map((item, idx) =>
                        renderActionRow(item.action, idx, 'ov-hidden-act', item.coverage, {
                          disposition: item.disposition,
                          key: item.key,
                        })
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Quiet Single-Line Provenance Footer (replaces 3 duplicate Tier-2 badges & Otto promo banner) */}
          {(() => {
            const provenanceParts: string[] = [];
            if (activeRun?.tier1Model) {
              provenanceParts.push(
                `Analyzed by ${activeRun.tier1Model}${
                  activeRun.escalatedToTier2 && activeRun.tier2Model
                    ? ` + ${activeRun.tier2Model}`
                    : ''
                }`
              );
            } else if (activeRun?.escalatedToTier2 && activeRun.tier2Model) {
              provenanceParts.push(`Analyzed by ${activeRun.tier2Model}`);
            }
            if (runDur) {
              provenanceParts.push(`Duration ${runDur}`);
            }
            if (escalationReasons.length > 0) {
              provenanceParts.push(`Escalated: ${escalationReasons.join(' • ')}`);
            }
            if (provenanceParts.length === 0 && !onOpenDefensePlans) return null;

            return (
              <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                <div
                  className="truncate max-w-4xl min-w-0"
                  title={provenanceParts.join(' · ')}
                >
                  {provenanceParts.join(' · ')}
                </div>

                {onOpenDefensePlans && (
                  <button
                    type="button"
                    onClick={onOpenDefensePlans}
                    className="inline-flex items-center gap-1 text-[var(--color-brand-text)] hover:underline whitespace-nowrap flex-shrink-0 cursor-pointer"
                  >
                    <Shield className="w-3 h-3 shrink-0" />
                    <span>Otto Defense Plans &amp; Leases</span>
                    <ArrowRight className="w-3 h-3 shrink-0" />
                  </button>
                )}
              </div>
            );
          })()}
        </section>
      ) : (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm text-xs text-slate-600 dark:text-slate-400 flex items-center gap-2.5">
          <BrainCircuit className="w-4 h-4 text-slate-400 shrink-0" />
          <span>
            {activeRun
              ? 'No Gemini 4 narrative brief was recorded for this run.'
              : 'Run your first 360° Threat Audit to generate a Gemini 4 Security Brief and populate posture metrics.'}
          </span>
        </div>
      )}
    </div>
  );
};
