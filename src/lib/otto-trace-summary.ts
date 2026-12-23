import type { OttoTraceDetailDto, OttoTraceRunRow, OttoTraceStepRow } from './types';

export type TraceActionKind =
  | 'APPROVAL_REQUIRED'
  | 'STAGE_PATCH'
  | 'DEPLOY_GATED'
  | 'SECURITY_FIX'
  | 'REVIEW'
  | 'FOLLOW_UP';

export type TraceRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'NONE';

export interface TraceActionableItem {
  id: string;
  title: string;
  description: string;
  kind: TraceActionKind;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  badgeLabel: string;
  actionCode?: string;
  targetAsset?: string;
}

export interface TraceCheckSummary {
  tool: string;
  label: string;
  summary: string;
  itemsCount?: number;
  durationMs?: number;
}

export interface PlainEnglishTraceBrief {
  headline: string;
  whatWasFound: string;
  whatIsSuggested: string;
  riskLevel: TraceRiskLevel;
  riskSummary: string | null;
  actionableItems: TraceActionableItem[];
  hasActionableItems: boolean;
  checksPerformed: TraceCheckSummary[];
  source: 'DEEP_THINKING' | 'STEPS' | 'OUTCOME_ONLY';
}

export interface TraceListItemSummary {
  label: string;
  subtitle: string;
  needsAttention: boolean;
  badgeLabel: string | null;
  badgeVariant: 'warning' | 'danger' | 'info' | 'success' | 'neutral';
}

const TOOL_LABELS: Record<string, string> = {
  inspect_threat_soc_sqlite: 'Threat SOC Findings',
  inspect_deploy_telemetry: 'Recent Deploy Runs',
  inspect_system_logs: 'SRE Audit & System Logs',
  inspect_otto_policy_and_suricata: 'Policies & Suricata Budget',
  get_upgrade_radar: 'Upgrade & Vulnerability Radar',
  inspect_console_sessions: 'Console Sessions',
  inspect_unifi_lan: 'UniFi LAN & Devices',
  inspect_wsh_host: 'WSH Host Health',
  inspect_ssl_certs: 'SSL Certificate Health',
  inspect_backups: 'GFS Backup Status',
};

const KNOWN_ACTION_CODES: Array<{
  code: string;
  title: string;
  kind: TraceActionKind;
  badgeLabel: string;
  defaultSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}> = [
  {
    code: 'stage_worktree_patch',
    title: 'Approve Local Patch Staging',
    kind: 'APPROVAL_REQUIRED',
    badgeLabel: 'L3 Approval Needed',
    defaultSeverity: 'HIGH',
  },
  {
    code: 'deploy_verified_patch',
    title: 'Deploy Verified Patch (Separate Approval)',
    kind: 'DEPLOY_GATED',
    badgeLabel: 'Follow-Up Gate',
    defaultSeverity: 'MEDIUM',
  },
  {
    code: 'wsh_apt_dist_upgrade',
    title: 'Approve WSH APT System Upgrade',
    kind: 'APPROVAL_REQUIRED',
    badgeLabel: 'L3 Approval Needed',
    defaultSeverity: 'HIGH',
  },
  {
    code: 'wsh_reboot_host',
    title: 'Approve WSH Host Reboot',
    kind: 'APPROVAL_REQUIRED',
    badgeLabel: 'L3 Approval Needed',
    defaultSeverity: 'HIGH',
  },
  {
    code: 'renew_ssl_cert',
    title: 'Renew SSL Certificate',
    kind: 'FOLLOW_UP',
    badgeLabel: 'TLS Renewal',
    defaultSeverity: 'MEDIUM',
  },
  {
    code: 'apply_cf_permanent_waf',
    title: 'Apply Permanent Cloudflare WAF Rule',
    kind: 'APPROVAL_REQUIRED',
    badgeLabel: 'WAF Approval',
    defaultSeverity: 'HIGH',
  },
  {
    code: 'apply_cf_temp_challenge',
    title: 'Apply Temporary Cloudflare Challenge',
    kind: 'SECURITY_FIX',
    badgeLabel: 'Edge Defense',
    defaultSeverity: 'MEDIUM',
  },
  {
    code: 'rollback_n3_db_safe',
    title: 'Execute DB-Safe N-3 Rollback',
    kind: 'APPROVAL_REQUIRED',
    badgeLabel: 'Rollback Needed',
    defaultSeverity: 'CRITICAL',
  },
  {
    code: 'restart_container',
    title: 'Restart Application Container',
    kind: 'FOLLOW_UP',
    badgeLabel: 'Container Restart',
    defaultSeverity: 'MEDIUM',
  },
  {
    code: 'prune_buildkit_cache',
    title: 'Prune Local BuildKit Cache',
    kind: 'FOLLOW_UP',
    badgeLabel: 'Disk Hygiene',
    defaultSeverity: 'LOW',
  },
];

function stripMarkdown(raw: string): string {
  return raw
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^#+\s*/gm, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function humanizeToolName(tool: string): string {
  if (TOOL_LABELS[tool]) return TOOL_LABELS[tool];
  return tool
    .replace(/^(inspect_|get_|run_|check_)/, '')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function parseChecksFromSteps(steps: OttoTraceStepRow[]): TraceCheckSummary[] {
  const checks: TraceCheckSummary[] = [];
  for (const step of steps) {
    if (step.stepType.toUpperCase() !== 'TOOL_CALL') continue;
    const raw = (step.structuredPayloadJson || '').trim();
    if (!raw.startsWith('[')) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) continue;
      for (const entry of parsed) {
        if (!entry || typeof entry !== 'object') continue;
        const obj = entry as Record<string, unknown>;
        const tool = typeof obj.tool === 'string' ? obj.tool.trim() : '';
        const summary = typeof obj.summary === 'string' ? obj.summary.trim() : '';
        if (!tool) continue;
        checks.push({
          tool,
          label: humanizeToolName(tool),
          summary: summary || 'Completed read-only check',
          itemsCount: typeof obj.itemsCount === 'number' ? obj.itemsCount : undefined,
          durationMs: typeof obj.durationMs === 'number' ? obj.durationMs : undefined,
        });
      }
    } catch {
      // Ignore malformed tool payload
    }
  }
  return checks;
}

interface ParsedMarkdownSections {
  headline: string | null;
  issue: string | null;
  proposal: string | null;
  risk: string | null;
  nextSteps: string | null;
  introParagraph: string | null;
}

function parseThinkingMarkdownSections(md: string): ParsedMarkdownSections {
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  let headline: string | null = null;
  const introLines: string[] = [];
  const buckets: {
    issue: string[];
    proposal: string[];
    risk: string[];
    nextSteps: string[];
  } = {
    issue: [],
    proposal: [],
    risk: [],
    nextSteps: [],
  };

  let activeBucket: keyof typeof buckets | null = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    // First bold title line or heading
    if (!headline) {
      const boldTitleMatch = line.match(/^\*\*([^*]+)\*\*$/);
      const headingMatch = line.match(/^#{1,4}\s+(.+)$/);
      if (boldTitleMatch) {
        headline = stripMarkdown(boldTitleMatch[1]);
        continue;
      }
      if (headingMatch) {
        headline = stripMarkdown(headingMatch[1]);
        continue;
      }
    }

    // Numbered/bulleted labeled item: `1. **The Issue**: ...` or `- **Proposal**: ...`
    const labeledMatch = line.match(/^(?:\d+\.\s+|[-*+]\s+)?\*\*([^*]+)\*\*\s*[:—-]\s*(.+)$/);
    if (labeledMatch) {
      const keyLabel = stripMarkdown(labeledMatch[1]).toLowerCase();
      const body = stripMarkdown(labeledMatch[2]);
      if (/(the\s+issue|finding|problem|what\s+was\s+found|root\s+cause|issue|alert)/.test(keyLabel)) {
        activeBucket = 'issue';
        buckets.issue.push(body);
        continue;
      }
      if (/(the\s+proposal|proposal|recommendation|suggested|recommended|fix|action|remediation)/.test(keyLabel)) {
        activeBucket = 'proposal';
        buckets.proposal.push(body);
        continue;
      }
      if (/(risk|blast\s+radius|impact|safety)/.test(keyLabel)) {
        activeBucket = 'risk';
        buckets.risk.push(body);
        continue;
      }
      if (/(next\s+steps?|follow[\s-]?up|after\s+approval|what\s+happens\s+next)/.test(keyLabel)) {
        activeBucket = 'nextSteps';
        buckets.nextSteps.push(body);
        continue;
      }
    }

    // Section heading that changes active bucket
    const headingBucketMatch = line.match(/^#{1,4}\s+(.+)$/);
    if (headingBucketMatch) {
      const h = stripMarkdown(headingBucketMatch[1]).toLowerCase();
      if (/(issue|finding|problem|root\s+cause)/.test(h)) {
        activeBucket = 'issue';
        continue;
      }
      if (/(proposal|recommend|suggest|action|fix)/.test(h)) {
        activeBucket = 'proposal';
        continue;
      }
      if (/(risk|blast\s+radius|impact)/.test(h)) {
        activeBucket = 'risk';
        continue;
      }
      if (/(next\s+step|follow[\s-]?up)/.test(h)) {
        activeBucket = 'nextSteps';
        continue;
      }
    }

    if (activeBucket) {
      buckets[activeBucket].push(stripMarkdown(line.replace(/^(?:\d+\.\s+|[-*+]\s+)/, '')));
    } else if (!/^here is my breakdown/i.test(line)) {
      introLines.push(stripMarkdown(line));
    }
  }

  return {
    headline,
    issue: buckets.issue.length > 0 ? buckets.issue.join(' ') : null,
    proposal: buckets.proposal.length > 0 ? buckets.proposal.join(' ') : null,
    risk: buckets.risk.length > 0 ? buckets.risk.join(' ') : null,
    nextSteps: buckets.nextSteps.length > 0 ? buckets.nextSteps.join(' ') : null,
    introParagraph: introLines.length > 0 ? introLines.join(' ') : null,
  };
}

function classifyRiskLevel(riskText: string | null, rawText: string): TraceRiskLevel {
  const combined = (riskText || rawText).toLowerCase();
  if (!riskText) {
    if (/\bcritical\b/.test(combined)) return 'HIGH';
    return 'NONE';
  }
  if (/(essentially zero|zero risk|minimal|completely isolated|no production|won't touch the live|read-only|low risk)/.test(combined)) {
    return 'LOW';
  }
  if (/(critical|data loss|irreversible|tier-?0)/.test(combined)) {
    return 'CRITICAL';
  }
  if (/(high risk|significant|downtime|production outage|destructive)/.test(combined)) {
    return 'HIGH';
  }
  return 'MEDIUM';
}

function detectTargetAsset(text: string, fallbackSlug?: string | null): string | undefined {
  const knownApps = [
    'SpendyLedger',
    'PanoramaAuth',
    'BiomedMaven',
    'WaterAnalyzer',
    'TastyBasket',
    'EnergyAnalyzer',
    'PanoramaResources',
    'PanoramaSRE',
    'PanoramaUiKit',
    'ParakithSite',
    'WSH',
  ];
  for (const app of knownApps) {
    if (new RegExp(`\\b${app}\\b`, 'i').test(text)) {
      return app;
    }
  }
  if (fallbackSlug && fallbackSlug !== 'fleet') {
    return fallbackSlug;
  }
  return undefined;
}

function extractActionableItems(
  fullText: string,
  sections: ParsedMarkdownSections,
  run: OttoTraceRunRow
): TraceActionableItem[] {
  const items: TraceActionableItem[] = [];
  const seenCodes = new Set<string>();
  const targetAsset = detectTargetAsset(fullText, run.assetSlug);

  // 1. High-severity CVE / vulnerability callout when present
  const cveMatch = fullText.match(
    /(high-severity|critical)\s+(?:security\s+)?vulnerability[^.]*?(?:for\s+`?([a-z0-9@/_-]+)`?|in\s+`?([a-z0-9@/_-]+)`?)/i
  );
  if (cveMatch || /\bNPM\s+CVE\b/i.test(fullText)) {
    const pkgMatch = fullText.match(/`([a-z0-9@/_-]+)`\s*\((?:which is currently running|currently running)?[^)]*<?(\d+\.\d+\.\d+)?/i);
    const pkgName = pkgMatch?.[1] && !/^[A-Z]/.test(pkgMatch[1]) ? pkgMatch[1] : undefined;
    items.push({
      id: 'act-sec-vuln',
      title: pkgName
        ? `Security Vulnerability Flagged: ${pkgName}`
        : 'Security Vulnerability Flagged',
      description: sections.issue || 'A high-severity dependency or security vulnerability was identified and has a patch available.',
      kind: 'SECURITY_FIX',
      severity: /\bcritical\b/i.test(fullText) ? 'CRITICAL' : 'HIGH',
      badgeLabel: /\bcritical\b/i.test(fullText) ? 'Critical CVE' : 'High-Severity Fix',
      actionCode: pkgName,
      targetAsset,
    });
  }

  // 2. Detect explicit compiled Otto action codes
  for (const def of KNOWN_ACTION_CODES) {
    if (!fullText.includes(def.code)) continue;
    if (seenCodes.has(def.code)) continue;
    seenCodes.add(def.code);

    let description = '';
    if (def.code === 'stage_worktree_patch' && sections.proposal) {
      description = sections.proposal;
    } else if (def.code === 'deploy_verified_patch' && sections.nextSteps) {
      description = sections.nextSteps;
    } else {
      const sentenceMatch = fullText
        .split(/(?<=[.!?])\s+/)
        .find((s) => s.includes(def.code));
      description = stripMarkdown(sentenceMatch || sections.proposal || sections.nextSteps || def.title);
    }

    items.push({
      id: `act-${def.code}`,
      title: def.title,
      description,
      kind: def.kind,
      severity: def.defaultSeverity,
      badgeLabel: def.badgeLabel,
      actionCode: def.code,
      targetAsset,
    });
  }

  // 3. Fallback if trace failed or blocked without explicit action codes
  const finalState = (run.finalState || '').toUpperCase();
  if (items.length === 0 && (finalState === 'FAILED' || finalState === 'BLOCKED')) {
    items.push({
      id: 'act-trace-failed',
      title: `Review ${finalState === 'FAILED' ? 'Failed' : 'Blocked'} Execution`,
      description: run.errorText || run.outcomeSummary || 'Otto could not finish this run automatically and needs operator review.',
      kind: 'REVIEW',
      severity: 'HIGH',
      badgeLabel: finalState === 'FAILED' ? 'Action Needed' : 'Blocked',
      targetAsset,
    });
  } else if (items.length === 0 && /\bL3_APPROVAL\b/.test(fullText)) {
    items.push({
      id: 'act-l3-approval',
      title: 'Operator Approval Required (L3)',
      description: sections.proposal || sections.nextSteps || 'Otto is waiting for desktop approval before proceeding.',
      kind: 'APPROVAL_REQUIRED',
      severity: 'HIGH',
      badgeLabel: 'L3 Approval Needed',
      targetAsset,
    });
  }

  return items;
}

function isRoboticOutcomeSummary(outcome?: string | null): boolean {
  const s = (outcome || '').trim();
  if (!s) return true;
  return /^Answered Ask Otto turn using /i.test(s);
}

/**
 * Distills a verbose Otto execution trace into an easy-to-read plain-English brief
 * highlighting what was found, what is suggested, risk/blast radius, checks performed,
 * and visually prominent actionable items.
 */
export function extractPlainEnglishTraceBrief(detail: OttoTraceDetailDto): PlainEnglishTraceBrief {
  const checksPerformed = parseChecksFromSteps(detail.steps);
  const thinkingMd = detail.steps
    .map((s) => (s.thinkingSummaryMd || '').trim())
    .filter(Boolean)
    .join('\n\n');

  if (thinkingMd) {
    const sections = parseThinkingMarkdownSections(thinkingMd);
    const whatWasFound =
      sections.issue ||
      sections.introParagraph ||
      (checksPerformed.length > 0
        ? `Ran ${checksPerformed.length} read-only checks across fleet telemetry.`
        : detail.run.outcomeSummary || 'No findings recorded.');

    const whatIsSuggested =
      [sections.proposal, sections.nextSteps].filter(Boolean).join(' ') ||
      (sections.introParagraph && sections.issue ? '' : 'No immediate changes required — continue monitoring.');

    const riskLevel = classifyRiskLevel(sections.risk, thinkingMd);
    const actionableItems = extractActionableItems(thinkingMd, sections, detail.run);

    const headline =
      sections.headline ||
      (!isRoboticOutcomeSummary(detail.run.outcomeSummary)
        ? detail.run.outcomeSummary!
        : actionableItems[0]?.title || 'Otto Investigation Summary');

    return {
      headline,
      whatWasFound,
      whatIsSuggested: whatIsSuggested || 'Review the findings above and approve any staged next steps if needed.',
      riskLevel,
      riskSummary: sections.risk,
      actionableItems,
      hasActionableItems: actionableItems.length > 0,
      checksPerformed,
      source: 'DEEP_THINKING',
    };
  }

  const cleanOutcome = (detail.run.outcomeSummary || '').trim() || 'Completed with no narrative summary.';
  const actionableItems = extractActionableItems(cleanOutcome, {
    headline: null,
    issue: null,
    proposal: null,
    risk: null,
    nextSteps: null,
    introParagraph: cleanOutcome,
  }, detail.run);

  const checkHighlight =
    checksPerformed.length > 0
      ? ` Checks run: ${checksPerformed.map((c) => `${c.label} (${c.summary})`).join('; ')}.`
      : '';

  return {
    headline: cleanOutcome,
    whatWasFound: `${cleanOutcome}${checkHighlight}`,
    whatIsSuggested:
      actionableItems.length > 0
        ? actionableItems.map((a) => a.title).join(' · ')
        : detail.run.finalState === 'COMPLETED'
        ? 'No action needed — execution completed cleanly.'
        : 'Open the timeline steps below to inspect what needs attention.',
    riskLevel: detail.run.finalState === 'FAILED' ? 'HIGH' : 'NONE',
    riskSummary: null,
    actionableItems,
    hasActionableItems: actionableItems.length > 0,
    checksPerformed,
    source: checksPerformed.length > 0 ? 'STEPS' : 'OUTCOME_ONLY',
  };
}

/**
 * Produces operator-friendly display text and attention badges for rows in the Trace Ledger.
 */
export function summarizeTraceListItem(trace: OttoTraceRunRow): TraceListItemSummary {
  const state = (trace.finalState || '').toUpperCase();
  const outcome = (trace.outcomeSummary || '').trim();
  const isRobotic = isRoboticOutcomeSummary(outcome);

  if (state === 'FAILED' || state === 'BLOCKED') {
    return {
      label: outcome || `Execution ${state.toLowerCase()}`,
      subtitle: trace.errorText || `${trace.assetSlug} · Needs operator review`,
      needsAttention: true,
      badgeLabel: 'Action Needed',
      badgeVariant: 'danger',
    };
  }

  if (/(vulnerability|cve|approval|proposal|escalat|patch)/i.test(outcome)) {
    return {
      label: outcome,
      subtitle: `${trace.assetSlug} · Review recommendation`,
      needsAttention: true,
      badgeLabel: 'Review Suggested',
      badgeVariant: 'warning',
    };
  }

  if (isRobotic) {
    const modelLabel = trace.modelUsed ? ` via ${trace.modelUsed}` : '';
    return {
      label: `Otto Investigation (${trace.assetSlug})`,
      subtitle: `Deep-thinking analysis completed${modelLabel} — open to read plain-English findings & next steps`,
      needsAttention: false,
      badgeLabel: trace.thoughtTokens > 0 ? 'Has Summary' : null,
      badgeVariant: 'info',
    };
  }

  return {
    label: outcome || `${trace.triggerKind} · ${trace.domain}`,
    subtitle: `${trace.assetSlug} · ${trace.domain}`,
    needsAttention: false,
    badgeLabel: null,
    badgeVariant: 'neutral',
  };
}
