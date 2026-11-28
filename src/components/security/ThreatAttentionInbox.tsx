import React from 'react';
import { StatusBadge } from '@lagosr/panorama-ui-kit';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Mail,
  ShieldAlert,
} from 'lucide-react';
import { CopyableAddressText, CopyableValue } from '../ui/CopyableValue';
import { OttoIcon } from '../agent/OttoAvatar';
import { formatLocalDateTime } from '../../lib/formatters';
import {
  classifyFindingSurface,
  safeParseJson,
  severityToBadgeVariant,
} from '../../lib/threat-utils';
import type { ActionableSecuritySummary } from '../../lib/threat-actionability';
import type {
  OttoContextSeed,
  QuarantinedAccessEmailRow,
  ThreatActorRow,
  ThreatAllowlistRow,
} from '../../lib/types';
import {
  PolicyGrantProvenanceChips,
  extractFindingActorEmail,
  parsePolicyGrants,
  type ThreatSubViewTab,
} from './ThreatSharedHelpers';

interface ThreatAttentionInboxProps {
  /** Only show the calm 1-line All-Clear bar on the primary Triage & Brief tab. */
  showAllClearBar: boolean;
  actionableSummary: ActionableSecuritySummary;
  pendingQuarantined: QuarantinedAccessEmailRow[];
  allowlist: ThreatAllowlistRow[];
  actorEmailByIp: Map<string, { email: string; verified: boolean; source?: string }>;
  onNavigateTab: (tab: ThreatSubViewTab) => void;
  onInspectBlockedScanners: () => void;
  onJumpToThreatTarget: (
    targetTab: 'external' | 'internal',
    domId: string,
    opts?: { clearFindings?: boolean; clearActors?: boolean }
  ) => void;
  onAllowlistFindingTarget: (
    entryType: 'IP' | 'EMAIL',
    value: string,
    label: string
  ) => Promise<void>;
  onSetFindingDisposition: (
    findingId: string,
    disposition: 'ACTIVE' | 'RESOLVED' | 'SNOOZED' | 'DISMISSED',
    snoozeDays?: number,
    note?: string
  ) => Promise<void>;
  onAllowlistActor: (actor: ThreatActorRow) => Promise<void>;
  onApproveQuarantinedEmail: (email: string, defaultLabel?: string) => Promise<void>;
  onRejectQuarantinedEmail: (email: string) => Promise<void>;
  onAskOtto?: (seed: OttoContextSeed) => void;
}

/**
 * Zone 1 — Strictly Deterministic Attention Inbox.
 * Renders ONLY deterministic Stage-0 active HIGH/CRITICAL findings, collector outages,
 * deduplicated actionable actors, and pending quarantined Access emails.
 * LLM advisory suggestions NEVER light up this inbox.
 */
export const ThreatAttentionInbox: React.FC<ThreatAttentionInboxProps> = ({
  showAllClearBar,
  actionableSummary,
  pendingQuarantined,
  allowlist,
  actorEmailByIp,
  onNavigateTab,
  onInspectBlockedScanners,
  onJumpToThreatTarget,
  onAllowlistFindingTarget,
  onSetFindingDisposition,
  onAllowlistActor,
  onApproveQuarantinedEmail,
  onRejectQuarantinedEmail,
  onAskOtto,
}) => {
  const hasActionable = actionableSummary.totalActionable > 0;
  const hasQuarantine = pendingQuarantined.length > 0;

  // All-Clear calm single-line bar (mirrors Command HUD PriorityAttentionQueue)
  if (!hasActionable && !hasQuarantine) {
    if (!showAllClearBar) return null;
    const infoCount = actionableSummary.informationalOrResolvedFindings.length;
    const noiseCount = actionableSummary.backgroundNoiseActors.length;

    return (
      <div
        data-testid="threat-all-clear-bar"
        className="bg-white dark:bg-slate-900 border border-emerald-500/35 rounded-2xl px-4 py-3 shadow-sm flex flex-wrap items-center justify-between gap-3 tabular-nums"
      >
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            All Clear — Zero Actionable Threats
          </span>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            0 active threats · 0 quarantined emails · 0 outages
            {infoCount > 0 ? ` · ${infoCount} informational` : ''}
          </span>
        </div>

        {noiseCount > 0 && (
          <button
            type="button"
            onClick={onInspectBlockedScanners}
            className="btn-ghost text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
          >
            <span>Inspect Blocked Scanners ({noiseCount})</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Deterministic Active Critical/High Findings, Outages & Actionable Actors */}
      {hasActionable && (
        <div
          data-testid="threat-action-required-spotlight"
          className="bg-white dark:bg-slate-900 border-2 border-rose-500/60 rounded-2xl p-4 sm:p-5 shadow-md space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-rose-500 shrink-0" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                Needs Your Attention — {actionableSummary.totalActionable} Active Issue
                {actionableSummary.totalActionable === 1 ? '' : 's'}
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {actionableSummary.externalCount > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('external')}
                  className="btn-tonal text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                >
                  <span>External ({actionableSummary.externalCount})</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
              {actionableSummary.internalCount > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('internal')}
                  className="btn-tonal text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                >
                  <span>Internal ({actionableSummary.internalCount})</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>

          <div className="space-y-2.5 text-xs">
            {actionableSummary.collectorOutages.map((o) => (
              <div
                key={o.collector}
                className="px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-rose-500/40 flex flex-wrap items-center justify-between gap-2"
              >
                <div className="flex items-center gap-2">
                  <StatusBadge label="OUTAGE" variant="danger" />
                  <span className="font-semibold text-slate-900 dark:text-slate-100">{o.label}</span>
                </div>
                <span className="font-mono text-rose-600 dark:text-rose-400">{o.status}</span>
              </div>
            ))}

            {actionableSummary.actionableFindings.map((f) => {
              const isExt = classifyFindingSurface(f.sourceLayer) === 'external';
              const targetDomId = `threat-finding-${f.id}`;
              const spotlightMatchedEmail =
                f.ruleId === 'ORIGIN_BREACH_THROUGH'
                  ? safeParseJson<{ matchedAccessEmails?: string[] }>(f.evidenceJson, {})
                      .matchedAccessEmails?.[0]?.trim() || ''
                  : '';
              const isSpotlightEmailTrusted = Boolean(
                spotlightMatchedEmail &&
                  allowlist.some(
                    (r) =>
                      r.entryType === 'EMAIL' &&
                      r.value.trim().toLowerCase() === spotlightMatchedEmail.toLowerCase()
                  )
              );
              const resolvedEmail =
                extractFindingActorEmail(f) ||
                (f.actorIp ? actorEmailByIp.get(f.actorIp.trim().toLowerCase())?.email : null);

              return (
                <div
                  key={`spotlight-find-${f.id}`}
                  className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-rose-500/35 space-y-2"
                >
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-2.5 min-w-0">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <StatusBadge
                          label={f.severity}
                          variant={severityToBadgeVariant(f.severity)}
                        />
                        <span className="text-[11px] font-mono text-slate-500">{f.sourceLayer}</span>
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {f.title}
                        </span>
                      </div>
                      <p className="text-xs text-slate-700 dark:text-slate-300">
                        <CopyableAddressText text={f.summary} />
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      {spotlightMatchedEmail && !isSpotlightEmailTrusted && (
                        <button
                          type="button"
                          onClick={() =>
                            void onAllowlistFindingTarget(
                              'EMAIL',
                              spotlightMatchedEmail,
                              'Trusted Family / Zero Trust Email'
                            )
                          }
                          className="btn-tonal text-xs whitespace-nowrap flex-shrink-0"
                          title={`Trust Zero Trust email ${spotlightMatchedEmail} across rotating mobile IPs`}
                        >
                          Trust Email ({spotlightMatchedEmail})
                        </button>
                      )}
                      {isExt && f.actorIp && (
                        <button
                          type="button"
                          onClick={() =>
                            void onAllowlistFindingTarget(
                              'IP',
                              f.actorIp || '',
                              `${f.ruleId} (${f.host || 'Perimeter'})`
                            )
                          }
                          className="btn-ghost text-xs whitespace-nowrap flex-shrink-0"
                          title="Add static IP to local allowlist"
                        >
                          Allowlist IP
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          void onSetFindingDisposition(
                            f.id,
                            'RESOLVED',
                            undefined,
                            'Operator verified & resolved'
                          )
                        }
                        className="btn-secondary text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                        <span>Mark Resolved</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          onJumpToThreatTarget(isExt ? 'external' : 'internal', targetDomId, {
                            clearFindings: true,
                          })
                        }
                        className="btn-primary text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                      >
                        <span>Jump to Details</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                      {onAskOtto && (
                        <button
                          type="button"
                          onClick={() =>
                            onAskOtto({
                              kind: 'threat_finding',
                              entityId: f.id,
                              originView: 'security',
                              title: `${f.severity} Spotlight: ${f.title}`,
                              severity: f.severity,
                              summary: f.summary,
                              metadata: {
                                ruleId: f.ruleId,
                                sourceLayer: f.sourceLayer,
                                host: f.host,
                                actorIp: f.actorIp,
                              },
                              starterPrompts: [
                                `Audit spotlight finding "${f.title}" (${f.ruleId}): is it a detection defect / false positive, safe-to-drop noise, or a material threat?`,
                                `Recommend the safest next step for "${f.title}" under PanoramaSRE policy guardrails.`,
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
                  </div>

                  {(f.host || f.actorIp || f.actorAsn || resolvedEmail) && (
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-slate-600 dark:text-slate-400">
                      {f.host && <span>Host: {f.host}</span>}
                      {f.actorIp && (
                        <span>
                          IP: <CopyableValue value={f.actorIp} label="threat actor IP" />
                        </span>
                      )}
                      {resolvedEmail && (
                        <span className="inline-flex items-center gap-1 text-slate-800 dark:text-slate-200 font-semibold">
                          <Mail className="w-3 h-3 text-amber-500 shrink-0" />
                          <span>Email:</span>
                          <CopyableValue value={resolvedEmail} label="actor email" />
                        </span>
                      )}
                      {f.actorAsn && <span>ASN: {f.actorAsn}</span>}
                    </div>
                  )}
                </div>
              );
            })}

            {actionableSummary.deduplicatedActionableActors.map((a) => {
              const actorDomId = `threat-actor-${a.id}`;
              const info = a.ipAddress
                ? actorEmailByIp.get(a.ipAddress.trim().toLowerCase())
                : undefined;

              return (
                <div
                  key={`spotlight-actor-${a.id}`}
                  className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-rose-500/35 flex flex-col lg:flex-row lg:items-center justify-between gap-2.5"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <StatusBadge
                        label={a.highestSeverity}
                        variant={severityToBadgeVariant(a.highestSeverity)}
                      />
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {a.ipAddress ? (
                          <CopyableValue value={a.ipAddress} label="actor IP" />
                        ) : (
                          a.id
                        )}
                      </span>
                      {a.totalOrigin200s > 0 && (
                        <StatusBadge label={`${a.totalOrigin200s} Origin 200s`} variant="danger" />
                      )}
                      {a.latestClassification && (
                        <StatusBadge label={a.latestClassification} variant="accent" />
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                      {info && (
                        <span className="inline-flex items-center gap-1 text-slate-800 dark:text-slate-200 font-semibold">
                          <Mail className="w-3 h-3 text-amber-500 shrink-0" />
                          <CopyableValue value={info.email} label="actor email" />
                        </span>
                      )}
                      {(a.asn || a.asOrg) && (
                        <span>
                          {a.asn ? `AS${a.asn.replace(/^AS/i, '')}` : ''} {a.asOrg || ''}
                        </span>
                      )}
                      <span>{a.totalRequests} requests</span>
                      {a.country && <span>{a.country}</span>}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {a.disposition !== 'ALLOWLISTED' && (
                      <button
                        type="button"
                        onClick={() => void onAllowlistActor(a)}
                        className="btn-tonal text-xs whitespace-nowrap flex-shrink-0"
                      >
                        Allowlist IP
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        onJumpToThreatTarget('external', actorDomId, { clearActors: true })
                      }
                      className="btn-primary text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
                    >
                      <span>Jump to Actor</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                    {onAskOtto && (
                      <button
                        type="button"
                        onClick={() =>
                          onAskOtto({
                            kind: 'threat_actor',
                            entityId: a.id,
                            originView: 'security',
                            title: `Threat Actor ${a.ipAddress || a.id} (${a.highestSeverity})`,
                            severity: a.highestSeverity,
                            summary: `${a.totalRequests} requests, ${a.totalOrigin200s} origin 200s (${a.asOrg || a.asn || 'unknown ASN'}, ${a.country || 'unknown country'})`,
                            metadata: {
                              ip: a.ipAddress,
                              asn: a.asn,
                              asOrg: a.asOrg,
                              country: a.country,
                              origin200s: a.totalOrigin200s,
                              requests: a.totalRequests,
                            },
                            starterPrompts: [
                              `Is actor ${a.ipAddress || a.id} a MATERIAL_THREAT against our Next.js/SQLite/CF-Pages stack or NOISE_SAFE_DROP?`,
                              `Check whether ${a.ipAddress || a.id} could be a roaming family user or protected IP before proposing any Cloudflare action.`,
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
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Pending Quarantined Zero Trust Access Emails */}
      {hasQuarantine && (
        <div
          data-testid="threat-quarantine-spotlight"
          className="bg-white dark:bg-slate-900 border-2 border-amber-500/60 rounded-2xl p-4 sm:p-5 shadow-md space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-5 h-5 text-amber-500 shrink-0" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                Quarantined Zero Trust Access Emails Pending Approval ({pendingQuarantined.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('allowlist')}
              className="btn-tonal text-xs flex items-center gap-1 whitespace-nowrap flex-shrink-0"
            >
              <span>Open Quarantine Queue</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-2 text-xs">
            {pendingQuarantined.map((q) => {
              const grants = parsePolicyGrants(q.policyGrantsJson);
              const firstPolicyName = grants[0]?.policyName;
              return (
                <div
                  key={`spotlight-quar-${q.email}`}
                  className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-amber-500/40 flex flex-col lg:flex-row lg:items-center justify-between gap-2.5"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge label="PENDING QUARANTINE" variant="warning" />
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        <CopyableValue value={q.email} label="quarantined email" />
                      </span>
                      <span className="text-[11px] font-mono text-slate-500">
                        First seen {formatLocalDateTime(q.firstSeenAt)}
                      </span>
                    </div>
                    <PolicyGrantProvenanceChips grants={grants} />
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        void onApproveQuarantinedEmail(
                          q.email,
                          firstPolicyName ? `${firstPolicyName} (wsh Access)` : undefined
                        )
                      }
                      className="btn-primary text-xs flex items-center gap-1.5 whitespace-nowrap flex-shrink-0"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Approve &amp; Allow</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void onRejectQuarantinedEmail(q.email)}
                      className="btn-danger text-xs whitespace-nowrap flex-shrink-0"
                    >
                      Reject
                    </button>
                    {onAskOtto && (
                      <button
                        type="button"
                        onClick={() =>
                          onAskOtto({
                            kind: 'quarantined_email',
                            entityId: q.email,
                            originView: 'security',
                            title: `Quarantined Zero Trust Email: ${q.email}`,
                            severity: 'MEDIUM',
                            summary: `Discovered in wsh.panoramadr.com Cloudflare Access policies (status: ${q.status}, first seen ${q.firstSeenAt}).`,
                            metadata: { email: q.email, status: q.status, grants },
                            starterPrompts: [
                              `Audit quarantined email ${q.email}: which Cloudflare Access policies granted it access and is there any anomalous login activity?`,
                              `Should ${q.email} be approved into the Zero Trust allowlist or rejected?`,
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
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
