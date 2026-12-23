import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  extractPlainEnglishTraceBrief,
  summarizeTraceListItem,
} from '../otto-trace-summary';
import { OttoTraceBriefCard } from '../../components/agent/OttoTraceInspectorDrawer';
import type { OttoTraceDetailDto, OttoTraceRunRow } from '../types';

function makeSpendyTraceDetail(): OttoTraceDetailDto {
  return {
    run: {
      id: 'trace-1c46da94-a1ed-4dc9-8c97-fcc98530d41d',
      triggerKind: 'CHAT',
      domain: 'CONVERSATION',
      assetSlug: 'fleet',
      finalState: 'COMPLETED',
      modelUsed: 'gemini-4-neon',
      thinkingLevel: 'high',
      inputTokens: 9419,
      outputTokens: 384,
      thoughtTokens: 772,
      durationMs: 12008,
      startedAt: '2026-12-23T17:18:25.230859300+00:00',
      completedAt: '2026-12-23T17:18:37.225484800+00:00',
      outcomeSummary: 'Answered Ask Otto turn using Neon (772 thought tokens)',
    },
    steps: [
      {
        id: 'step-1',
        traceRunId: 'trace-1c46da94-a1ed-4dc9-8c97-fcc98530d41d',
        stepIndex: 0,
        stepType: 'TRIGGER',
        title: 'Ask Otto turn in thread thread-dc0353ce-89b0-4187-a521-7c7c80c7fc01',
        status: 'OK',
        durationMs: 0,
        structuredPayloadJson: JSON.stringify({
          hasContextSeed: true,
          modelSelected: 'gemini-4-neon',
          thinkingLevel: 'high',
        }),
        createdAt: '2026-12-23T17:18:25.230859300+00:00',
      },
      {
        id: 'step-2',
        traceRunId: 'trace-1c46da94-a1ed-4dc9-8c97-fcc98530d41d',
        stepIndex: 1,
        stepType: 'TOOL_CALL',
        title: 'Executed 6 read-only inspection tools',
        status: 'OK',
        durationMs: 51,
        structuredPayloadJson: JSON.stringify([
          { tool: 'inspect_threat_soc_sqlite', summary: '0 findings, 3 active actors, 4 quarantined emails', itemsCount: 7, durationMs: 2 },
          { tool: 'inspect_deploy_telemetry', summary: '10 recent deploy runs', itemsCount: 10, durationMs: 0 },
          { tool: 'inspect_system_logs', summary: '20 latest SRE audit/system entries', itemsCount: 20, durationMs: 0 },
          { tool: 'inspect_otto_policy_and_suricata', summary: '15 policies, 10 soak sessions, SSH SYN budget 0/2', itemsCount: 25, durationMs: 0 },
          { tool: 'get_upgrade_radar', summary: '20 open/staged radar items, 0 verified patches, 34 MCP handoffs', itemsCount: 54, durationMs: 0 },
          { tool: 'inspect_console_sessions', summary: '8 recent smoke/deploy/failed console sessions', itemsCount: 8, durationMs: 49 },
        ]),
        createdAt: '2026-12-23T17:18:25.281859300+00:00',
      },
      {
        id: 'step-3',
        traceRunId: 'trace-1c46da94-a1ed-4dc9-8c97-fcc98530d41d',
        stepIndex: 2,
        stepType: 'LLM_THINKING',
        title: 'Gemini Neon (high) deep reasoning complete (772 thought tokens)',
        status: 'OK',
        durationMs: 11937,
        thinkingSummaryMd: [
          '**SpendyLedger Vulnerability Patch and Staging Proposal**',
          '',
          'Looking at this proposal, I need to address a high-severity security vulnerability in `SpendyLedger` involving a production dependency update for `papaparse` (which is currently running a version `<5.7.1`).',
          '',
          'Here is my breakdown of what is happening and what is being asked:',
          '',
          '1. **The Issue**: Otto\'s vulnerability radar flagged an NPM CVE in `papaparse` for the Spendy app. It\'s a high-severity alert, and a standard patch is available to resolve it.',
          '2. **The Proposal (`stage_worktree_patch`)**: Otto isn\'t trying to push code to production right now. Instead, it\'s asking for my permission (`L3_APPROVAL`) to spin up an isolated git worktree locally, apply the `papaparse` patch to `package.json`, and run the standard build and test suites to verify that the update won\'t break anything.',
          '3. **Risk and Blast Radius**: The risk here is essentially zero. Staging a worktree patch is completely isolated—it won\'t touch the live SpendyLedger container or production environment, and it won\'t touch the database.',
          '4. **Next Steps**: If I approve this, Otto will stage the patch, run verification tests, and then come back to me with a *separate* proposal (`deploy_verified_patch`) before any actual deployment happens.',
        ].join('\n'),
        structuredPayloadJson: JSON.stringify({
          inputTokens: 9419,
          model: 'gemini-4-neon',
          outputTokens: 384,
          thinkingLevel: 'high',
          thoughtTokens: 772,
        }),
        createdAt: '2026-12-23T17:18:37.225484800+00:00',
      },
    ],
  };
}

describe('extractPlainEnglishTraceBrief', () => {
  it('extracts plain-English summary, risk, checks, and actionable items from SpendyLedger vulnerability trace', () => {
    const brief = extractPlainEnglishTraceBrief(makeSpendyTraceDetail());

    expect(brief.headline).toContain('SpendyLedger Vulnerability Patch');
    expect(brief.whatWasFound).toMatch(/papaparse/i);
    expect(brief.whatWasFound).toMatch(/high-severity|NPM CVE/i);
    expect(brief.whatIsSuggested).toMatch(/isolated git worktree|stage the patch|permission/i);
    expect(brief.riskLevel).toBe('LOW');
    expect(brief.riskSummary).toMatch(/isolated|zero/i);

    expect(brief.hasActionableItems).toBe(true);
    expect(brief.actionableItems.length).toBeGreaterThanOrEqual(2);
    expect(brief.actionableItems.some((item) => item.kind === 'APPROVAL_REQUIRED')).toBe(true);
    expect(brief.actionableItems.some((item) => item.actionCode === 'stage_worktree_patch')).toBe(true);
    expect(brief.actionableItems.some((item) => item.actionCode === 'deploy_verified_patch')).toBe(true);

    expect(brief.checksPerformed).toHaveLength(6);
    expect(brief.checksPerformed[0].label).toMatch(/Threat SOC/i);
    expect(brief.checksPerformed[4].summary).toContain('20 open/staged radar items');
  });

  it('handles traces without deep-thinking markdown gracefully', () => {
    const minimal: OttoTraceDetailDto = {
      run: {
        id: 'trace-minimal-1',
        triggerKind: 'STEADY_STATE',
        domain: 'HEAL',
        assetSlug: 'wsh',
        finalState: 'COMPLETED',
        inputTokens: 0,
        outputTokens: 0,
        thoughtTokens: 0,
        durationMs: 420,
        startedAt: '2026-12-23T17:00:00Z',
        outcomeSummary: 'All 6 fleet containers healthy; zero anomalies detected.',
      },
      steps: [],
    };

    const brief = extractPlainEnglishTraceBrief(minimal);
    expect(brief.headline).toBe('All 6 fleet containers healthy; zero anomalies detected.');
    expect(brief.whatWasFound).toContain('All 6 fleet containers healthy');
    expect(brief.hasActionableItems).toBe(false);
    expect(brief.actionableItems).toHaveLength(0);
  });

  it('renders OttoTraceBriefCard with clear plain-English sections and solid M3 surfaces', () => {
    const brief = extractPlainEnglishTraceBrief(makeSpendyTraceDetail());
    const html = renderToStaticMarkup(<OttoTraceBriefCard brief={brief} />);

    expect(html).toContain('Plain-English Summary');
    expect(html).toContain('What Was Found');
    expect(html).toContain('What Otto Suggests');
    expect(html).toContain('Actionable Items');
    expect(html).toContain('stage_worktree_patch');
    expect(html).toContain('deploy_verified_patch');
    expect(html).toContain('L3 Approval Needed');
    expect(html).toContain('Checks Performed (6)');
    expect(html).toContain('bg-white dark:bg-slate-900');
  });
});

describe('summarizeTraceListItem', () => {
  it('flags failed or vulnerability/proposal trace rows for operator attention', () => {
    const failedRow: OttoTraceRunRow = {
      id: 'trace-fail-1',
      triggerKind: 'AUTO_HEAL',
      domain: 'UPGRADE',
      assetSlug: 'spendy',
      finalState: 'FAILED',
      inputTokens: 0,
      outputTokens: 0,
      thoughtTokens: 0,
      durationMs: 1200,
      startedAt: '2026-12-23T17:00:00Z',
      outcomeSummary: 'Verification failed after papaparse patch',
    };

    const summary = summarizeTraceListItem(failedRow);
    expect(summary.needsAttention).toBe(true);
    expect(summary.badgeLabel).toBe('Action Needed');

    const chatRow: OttoTraceRunRow = {
      id: 'trace-chat-1',
      triggerKind: 'CHAT',
      domain: 'CONVERSATION',
      assetSlug: 'fleet',
      finalState: 'COMPLETED',
      modelUsed: 'gemini-4-neon',
      thinkingLevel: 'high',
      inputTokens: 9419,
      outputTokens: 384,
      thoughtTokens: 772,
      durationMs: 12008,
      startedAt: '2026-12-23T17:18:25Z',
      outcomeSummary: 'Answered Ask Otto turn using Neon (772 thought tokens)',
    };

    const chatSummary = summarizeTraceListItem(chatRow);
    expect(chatSummary.label).toMatch(/Otto Investigation|Ask Otto/i);
    expect(chatSummary.needsAttention).toBe(false);
  });
});
