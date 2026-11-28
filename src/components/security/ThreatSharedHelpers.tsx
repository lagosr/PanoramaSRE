import { parseUtcDate } from '../../lib/formatters';
import { safeParseJson } from '../../lib/threat-utils';
import type { CfAccessPolicyGrantDto, ThreatFindingRow } from '../../lib/types';

export type ThreatSubViewTab = 'overview' | 'external' | 'internal' | 'public_edge' | 'allowlist';

export interface ThreatAuditProgressUiState {
  runId: string;
  stage: string;
  label: string;
  message: string;
  level: string;
  startedAtMs: number;
}

export const AUDIT_PIPELINE_STEPS = [
  { key: 'collect', label: '1. Collect (CF / UniFi / WSH)' },
  { key: 'stage0', label: '2. Stage 0 Triage' },
  { key: 'stage1', label: '3. Gemini Base (Hydrogen)' },
  { key: 'stage2', label: '4. Deep AI & Save' },
];

export function parsePolicyGrants(grantsJson: string): CfAccessPolicyGrantDto[] {
  const parsed = safeParseJson<CfAccessPolicyGrantDto[]>(grantsJson, []);
  return Array.isArray(parsed) ? parsed : [];
}

export function extractFindingActorEmail(f: ThreatFindingRow): string | null {
  const parsed = safeParseJson<{
    matchedAccessEmails?: string[];
    email?: string;
    actorEmail?: string;
  }>(f.evidenceJson, {});
  const candidate =
    parsed.matchedAccessEmails?.[0]?.trim() ||
    parsed.email?.trim() ||
    parsed.actorEmail?.trim() ||
    '';
  return candidate || null;
}

export function formatRunDuration(startedAt: string, completedAt?: string | null): string | null {
  const s = parseUtcDate(startedAt);
  const c = parseUtcDate(completedAt);
  if (!s || !c) return null;
  const secs = Math.max(0, Math.round((c.getTime() - s.getTime()) / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${mins}m ${rem}s`;
}

export function tier2ModelShortLabel(model?: string | null): string {
  const m = (model || '').trim().toLowerCase();
  if (m === 'gemini-4-carbon') return 'Carbon';
  if (m === 'gemini-4-hydrogen') return 'Hydrogen';
  return 'Neon';
}

export function stageToStepIndex(stage: string | undefined): number {
  switch ((stage || '').toLowerCase()) {
    case 'stage0':
      return 1;
    case 'stage1':
      return 2;
    case 'forensics':
    case 'stage2':
    case 'persist':
    case 'done':
      return 3;
    default:
      return 0;
  }
}

export function isCollectorNominal(status: string): boolean {
  const s = (status || '').trim().toLowerCase();
  return (
    s === 'ok' ||
    s === 'connected' ||
    s === 'ready' ||
    s === 'healthy' ||
    s === 'cached'
  );
}

export function PolicyGrantProvenanceChips({ grants }: { grants: CfAccessPolicyGrantDto[] }) {
  if (grants.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
      {grants.map((g, idx) => (
        <span
          key={`${g.policyId || idx}-${g.viaGroupId || 'direct'}`}
          className="inline-flex flex-wrap items-center gap-1.5 px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300"
        >
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            {g.policyName || 'Unnamed Policy'}
          </span>
          <span className="text-slate-500">#{g.precedence}</span>
          <span className="px-1 py-0.2 rounded bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
            {g.reusable ? 'Reusable' : 'App-Local'}
          </span>
          {g.sessionDuration && <span>{g.sessionDuration}</span>}
          {g.viaGroupName && (
            <span className="text-amber-700 dark:text-amber-300">Group: {g.viaGroupName}</span>
          )}
          {g.policyCreatedAt && (
            <span className="text-slate-500">Created {g.policyCreatedAt.slice(0, 10)}</span>
          )}
          {g.policyUpdatedAt && (
            <span className="text-slate-500">Updated {g.policyUpdatedAt.slice(0, 10)}</span>
          )}
        </span>
      ))}
    </div>
  );
}
