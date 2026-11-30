import { describe, it, expect, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { ThreatIntelView } from '../../components/security/ThreatIntelView';
import { buildHudIncidentQueue, type HudSynthesisInput } from '../hud-synthesis';
import type {
  QuarantinedAccessEmailRow,
  ThreatAuditRunRow,
  ThreatFindingRow,
  ThreatRunDetailDto,
} from '../types';

function makeBaseHudInput(overrides: Partial<HudSynthesisInput> = {}): HudSynthesisInput {
  return {
    apps: [],
    appliances: [],
    isInitialSyncComplete: true,
    networkPosture: 'LAN_DIRECT',
    ...overrides,
  };
}

function makeHighFinding(): ThreatFindingRow {
  return {
    id: 'f1',
    runId: 'run-1',
    sourceLayer: 'CLOUDFLARE',
    ruleId: 'ORIGIN_BREACH_THROUGH',
    severity: 'HIGH',
    category: 'ORIGIN_BREACH',
    title: 'Untrusted Origin Response on Strict Private Route (2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8)',
    summary:
      '2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8 (AS21928 T-Mobile USA, Inc., US) received 364 origin 200/302 responses on protected routes.',
    actorIp: '2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8',
    actorAsn: 'AS21928',
    host: 'wsh.panoramadr.com',
    rayIdsJson: '["a5fc0f226933d302"]',
    evidenceJson: JSON.stringify({
      rayIds: ['a5fc0f226933d302'],
      matchedAccessEmails: ['family@example.com'],
      authProofStatus: 'UNALLOWLISTED_ACCESS_EMAIL',
    }),
    createdAt: '2026-11-25 00:00:46',
    disposition: 'ACTIVE',
  };
}

function makeRun(): ThreatAuditRunRow {
  return {
    id: 'run-1',
    triggerSource: 'MANUAL',
    windowStart: '2026-11-24T00:00:00Z',
    windowEnd: '2026-11-25T00:00:46Z',
    windowHours: 24,
    startedAt: '2026-11-24T23:58:00Z',
    completedAt: '2026-11-25T00:00:46Z',
    status: 'COMPLETED',
    overallSeverity: 'HIGH',
    intrusionVerdict: 'SUSPECTED_INTRUSION',
    escalatedToTier2: true,
    tier2Model: 'gemini-4-carbon',
    collectorStatusesJson: JSON.stringify({
      cloudflare: 'OK',
      zeroTrust: 'OK',
      unifi: 'OK',
      wshAuth: 'OK',
      gemini: 'OK',
    }),
    zonesSummaryJson: '[]',
    zeroTrustSummaryJson: JSON.stringify({
      accessAppCount: 5,
      accessAllowed: 1,
      accessDenied: 0,
      tunnels: [],
      auditMutations: 0,
      verifiedFamilySessions: [
        {
          email: 'family@example.com',
          ipAddress: '2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8',
          authSource: 'Cloudflare Access (/64)',
          requests: 399,
          origin200s: 364,
          hosts: ['wsh.panoramadr.com'],
        },
      ],
    }),
    internalSummaryJson: JSON.stringify({
      unifiDevicesTotal: 4,
      unifiOfflineDevices: [],
      unifiClientsTotal: 10,
      newUnknownLanMacs: [],
      unifiPoliciesTotal: 5,
      panoramaAuthAvailable: true,
      panoramaAuthAnomalies: 0,
      sshAnomalyCount: 0,
      unifiSiemCefEvents: 0,
      unifiCefSecurityAlerts: 0,
    }),
  };
}

function makeDetail(): ThreatRunDetailDto {
  return {
    run: makeRun(),
    findings: [makeHighFinding()],
  };
}

describe('High-threat triage visibility and direct HUD drill-down', () => {
  it('surfaces concrete HIGH finding title, summary, and deep-link target in HUD incident queue', () => {
    const incidents = buildHudIncidentQueue(
      makeBaseHudInput({
        threatAlertCount: 1,
        threatAlertSeverity: 'warning',
        latestThreatRun: makeRun(),
        topThreatTitle:
          'HIGH: Untrusted Origin Response on Strict Private Route (2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8)',
        topThreatDetail:
          '2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8 (AS21928 T-Mobile USA, Inc., US) received 364 origin 200/302 responses • Host: wsh.panoramadr.com',
        topThreatTargetTab: 'external',
        topThreatFocusId: 'threat-finding-f1',
      })
    );

    const threatInc = incidents.find((i) => i.domain === 'threat');
    expect(threatInc).toBeDefined();
    expect(threatInc?.title).toContain('2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8');
    expect(threatInc?.detail).toContain('wsh.panoramadr.com');
    expect(threatInc?.primaryAction.label).toBe('Inspect High Threat');
    expect(threatInc?.primaryAction.threatTab).toBe('external');
    expect(threatInc?.primaryAction.threatFocusId).toBe('threat-finding-f1');
  });

  it('pins Action Required spotlight above the 3-card Live Security Posture strip with inline triage controls', () => {
    const html = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={makeDetail()}
        runs={[makeRun()]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
      />
    );

    const spotlightIdx = html.indexOf('data-testid="threat-action-required-spotlight"');
    const postureStripIdx = html.indexOf('data-testid="threat-live-posture-strip"');

    expect(spotlightIdx).toBeGreaterThan(-1);
    expect(postureStripIdx).toBeGreaterThan(-1);
    expect(spotlightIdx).toBeLessThan(postureStripIdx);

    expect(html).toContain('Private Perimeter');
    expect(html).toContain('Zero Trust &amp; Identity');
    expect(html).toContain('Internal LAN &amp; WSH');
    expect(html).toContain('2607:fb91:7c6:892:ac39:bbf2:83c8:a0d8');
    expect(html).toContain('Trust Email (family@example.com)');
    expect(html).toContain('Email:');
    expect(html).toContain('family@example.com');
    expect(html).toContain('1 Family Session Verified');
    expect(html).toContain('Mark Resolved');
    expect(html).toContain('Allowlist IP');
    expect(html).toContain('Jump to Details');
  });

  it('renders slim 3-layer Triage & Brief on All-Clear runs, keeps Zone 1 strictly deterministic, and isolates Parakith traffic', () => {
    const cleanRun = makeRun();
    cleanRun.overallSeverity = 'LOW';
    cleanRun.intrusionVerdict = 'NO_EVIDENCE';
    cleanRun.escalatedToTier2 = false;
    cleanRun.zonesSummaryJson = JSON.stringify([
      {
        id: 'zone-pan',
        name: 'panoramadr.com',
        totalRequests: 1200,
        firewallEventsCount: 14,
        untrustedOrigin200s: 0,
      },
      {
        id: 'zone-pk',
        name: 'parakith.com',
        totalRequests: 8500,
        firewallEventsCount: 220,
        untrustedOrigin200s: 0,
      },
    ]);
    cleanRun.publicEdgeSummaryJson = JSON.stringify({
      capturedAt: '2026-11-28T21:00:00Z',
      overallStatus: 'CLEAN',
      hostnames: ['www.parakith.com'],
      totalRequests: 8500,
      normalPublicRequests: 8280,
      droppedBotNoiseRequests: 220,
      droppedBotNoiseActors: 5,
      optInPostCount: 0,
      optIn400Count: 0,
      optIn5xxCount: 0,
      healthSigned200Count: 40,
      healthUnauth404Count: 0,
      injectionAttemptCount: 0,
      abuseFlags: [],
      topAbuseActors: [],
    });
    cleanRun.geminiBriefJson = JSON.stringify({
      overallSeverity: 'LOW',
      intrusionVerdict: 'NO_EVIDENCE',
      executiveSummary: 'All perimeter and internal controls are nominal.',
      zeroTrustAssessment: 'Hidden detailed Zero Trust essay on all-clear run.',
      internalNetworkAssessment: 'Hidden detailed Internal LAN essay on all-clear run.',
      recommendedActions: [
        {
          priority: 'IMMEDIATE',
          surface: 'INTERNAL_UNIFI',
          action: 'Review unused guest VLAN rule',
          rationale: 'Tighten egress hygiene.',
        },
        {
          priority: 'MONITOR',
          surface: 'CLOUDFLARE_WAF',
          action: 'Continue monitoring routine bots',
          rationale: 'Informational background noise.',
        },
      ],
    });

    const overviewHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={{ run: cleanRun, findings: [] }}
        runs={[cleanRun]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
      />
    );

    // Zone 1 stays calm emerald All-Clear even when AI emits an IMMEDIATE recommendation
    expect(overviewHtml).toContain('data-testid="threat-all-clear-bar"');
    expect(overviewHtml).not.toContain('data-testid="threat-action-required-spotlight"');

    // Removed redundant clutter blocks are absent
    expect(overviewHtml).not.toContain('Perimeter ↔ Internal Cross-Over Boundaries');
    expect(overviewHtml).not.toContain('Related Security &amp; Network Surfaces');
    expect(overviewHtml).not.toContain('Otto Proactive Defense:');

    // Zone 2 Private Perimeter shows strictly panoramadr.com (1,200), NOT 9,700 mixed with parakith.com
    expect(overviewHtml).toContain('1,200');
    expect(overviewHtml).not.toContain('9,700');
    expect(overviewHtml).toContain('data-testid="triage-public-edge-chip"');
    expect(overviewHtml).toContain('Public Edge (parakith.com):');
    expect(overviewHtml).toContain('Clean');

    // Zone 3 AI Brief shows Executive Summary + IMMEDIATE action, while domain essays & MONITOR advice start collapsed
    expect(overviewHtml).toContain('All perimeter and internal controls are nominal.');
    expect(overviewHtml).toContain('Review unused guest VLAN rule');
    expect(overviewHtml).toContain('data-testid="toggle-domain-assessments"');
    expect(overviewHtml).not.toContain('Hidden detailed Zero Trust essay on all-clear run.');
    expect(overviewHtml).toContain('data-testid="toggle-low-priority-advisories"');
    expect(overviewHtml).not.toContain('Continue monitoring routine bots');

    // Shared header omits Live Security Posture tiles on secondary tabs (e.g., external)
    const externalHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={{ run: cleanRun, findings: [] }}
        runs={[cleanRun]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="external"
      />
    );
    expect(externalHtml).toContain('data-testid="threat-command-header"');
    expect(externalHtml).not.toContain('data-testid="threat-live-posture-strip"');
    expect(externalHtml).not.toContain('data-testid="threat-all-clear-bar"');

    // Passive Public Edge chip stays neutral on ADVISORY flags and turns amber strictly on SEVERE_ABUSE
    const advisoryRun = {
      ...cleanRun,
      publicEdgeSummaryJson: JSON.stringify({
        capturedAt: '2026-11-28T21:00:00Z',
        overallStatus: 'ADVISORY',
        hostnames: ['www.parakith.com'],
        totalRequests: 200,
        normalPublicRequests: 190,
        droppedBotNoiseRequests: 10,
        droppedBotNoiseActors: 1,
        optInPostCount: 3,
        optIn400Count: 1,
        optIn5xxCount: 0,
        healthSigned200Count: 10,
        healthUnauth404Count: 2,
        injectionAttemptCount: 0,
        abuseFlags: [
          {
            code: 'PARAKITH_HEALTH_UNAUTH_PROBE',
            severity: 'ADVISORY',
            title: 'Unauthenticated /api/health probe',
            detail: 'Stealth 404 returned.',
            actorIp: '203.0.113.10',
            host: 'www.parakith.com',
            hitCount: 2,
            samplePaths: ['/api/health'],
            sampleRayIds: ['ray-adv-1'],
          },
        ],
        topAbuseActors: [],
      }),
    };
    const advisoryHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={{ run: advisoryRun, findings: [] }}
        runs={[advisoryRun]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
      />
    );
    const advChipMatch = advisoryHtml.match(/<button[^>]*data-testid="triage-public-edge-chip"[^>]*>[\s\S]*?<\/button>/);
    expect(advChipMatch).not.toBeNull();
    expect(advChipMatch![0]).toContain('Advisory');
    expect(advChipMatch![0]).not.toContain('bg-amber-500/10');
  });

  it('renders External Perimeter Findings before Cloudflare Custom WAF Rules and highlights focused finding', () => {
    const html = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={makeDetail()}
        runs={[makeRun()]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="external"
        initialFocusId="threat-finding-f1"
        initialNavNonce={1}
      />
    );

    const findingsIdx = html.indexOf('External Perimeter Findings');
    const actorsIdx = html.indexOf('Recurring External Threat Actors');
    const wafIdx = html.indexOf('id="cf-waf-rules-card"');

    expect(findingsIdx).toBeGreaterThan(-1);
    expect(actorsIdx).toBeGreaterThan(-1);
    expect(wafIdx).toBeGreaterThan(-1);
    expect(findingsIdx).toBeLessThan(wafIdx);
    expect(actorsIdx).toBeLessThan(wafIdx);
    expect(html).toContain('id="threat-finding-f1"');
    expect(html).toContain('ring-rose-500');
  });

  it('surfaces Amber Quarantine HUD incident targeting allowlist tab when PENDING emails exist', () => {
    const sampleGrant = JSON.stringify([
      {
        appUid: 'app-wsh',
        appName: 'WSH',
        appDomain: 'wsh.panoramadr.com',
        policyId: 'pol-fam',
        policyName: 'Family Access',
        decision: 'allow',
        precedence: 1,
        reusable: true,
        sessionDuration: '730h',
        policyCreatedAt: '2026-10-01T00:00:00Z',
        policyUpdatedAt: '2026-11-01T00:00:00Z',
      },
    ]);
    const pendingRow: QuarantinedAccessEmailRow = {
      email: 'newguest@gmail.com',
      status: 'PENDING',
      policyGrantsJson: sampleGrant,
      firstSeenAt: '2026-11-25T00:00:00Z',
      lastSeenAt: '2026-11-25T00:00:00Z',
    };

    const incidents = buildHudIncidentQueue(
      makeBaseHudInput({
        pendingQuarantinedEmails: [pendingRow],
      })
    );
    const quarInc = incidents.find((i) => i.id === 'inc-quarantine-emails');
    expect(quarInc).toBeDefined();
    expect(quarInc?.severity).toBe('warning');
    expect(quarInc?.title).toContain('1 Zero Trust Access Email Pending Quarantine Approval');
    expect(quarInc?.detail).toContain('newguest@gmail.com');
    expect(quarInc?.primaryAction.threatTab).toBe('allowlist');

    const clearedIncidents = buildHudIncidentQueue(
      makeBaseHudInput({
        pendingQuarantinedEmails: [{ ...pendingRow, status: 'APPROVED' }],
      })
    );
    expect(clearedIncidents.find((i) => i.id === 'inc-quarantine-emails')).toBeUndefined();
  });

  it('renders Amber Quarantine Spotlight and Allowlist wsh.panoramadr.com Policy Provenance', () => {
    const sampleGrant = JSON.stringify([
      {
        appUid: 'app-wsh',
        appName: 'WSH',
        appDomain: 'wsh.panoramadr.com',
        policyId: 'pol-fam',
        policyName: 'Family Access',
        decision: 'allow',
        precedence: 1,
        reusable: true,
        sessionDuration: '730h',
        policyCreatedAt: '2026-10-01T00:00:00Z',
        policyUpdatedAt: '2026-11-01T00:00:00Z',
        viaGroupName: 'Family Group',
      },
    ]);
    const pendingRow: QuarantinedAccessEmailRow = {
      email: 'newguest@gmail.com',
      status: 'PENDING',
      policyGrantsJson: sampleGrant,
      firstSeenAt: '2026-11-25T00:00:00Z',
      lastSeenAt: '2026-11-25T00:00:00Z',
    };
    const runWithPolicies = makeRun();
    const parsedZt = JSON.parse(runWithPolicies.zeroTrustSummaryJson || '{}');
    parsedZt.attachedAccessPolicies = [
      {
        appUid: 'app-wsh',
        appName: 'WSH',
        appDomain: 'wsh.panoramadr.com',
        policyId: 'pol-fam',
        policyName: 'Family Access',
        decision: 'allow',
        precedence: 1,
        reusable: true,
        sessionDuration: '730h',
        policyCreatedAt: '2026-10-01T00:00:00Z',
        policyUpdatedAt: '2026-11-01T00:00:00Z',
        emailCount: 1,
        emails: ['newguest@gmail.com'],
        broadRules: [],
      },
    ];
    runWithPolicies.zeroTrustSummaryJson = JSON.stringify(parsedZt);

    const spotlightHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={{ run: runWithPolicies, findings: [] }}
        runs={[runWithPolicies]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        quarantinedAccessEmails={[pendingRow]}
      />
    );
    expect(spotlightHtml).toContain('data-testid="threat-quarantine-spotlight"');
    expect(spotlightHtml).toContain('newguest@gmail.com');
    expect(spotlightHtml).toContain('Family Access');
    expect(spotlightHtml).toContain('#1');
    expect(spotlightHtml).toContain('Reusable');
    expect(spotlightHtml).toContain('730h');
    expect(spotlightHtml).toContain('Group: Family Group');
    expect(spotlightHtml).toContain('Approve &amp; Allow');
    expect(spotlightHtml).toContain('Reject');

    const allowlistHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={{ run: runWithPolicies, findings: [] }}
        runs={[runWithPolicies]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="allowlist"
        quarantinedAccessEmails={[pendingRow]}
      />
    );
    expect(allowlistHtml).toContain('Attached wsh.panoramadr.com Cloudflare Access Policies');
    expect(allowlistHtml).toContain('Cloudflare Access Quarantine Queue');
    expect(allowlistHtml).toContain('Sync Access Emails Now');
    expect(allowlistHtml).toContain('Family Access');
  });

  it('stacks Internal LAN and External Perimeter multi-button header cards vertically without shrink-0 crushing', () => {
    const internalHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={makeDetail()}
        runs={[makeRun()]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        onNavigateToUnifiZbf={vi.fn()}
        onNavigateToSiemRelease={vi.fn()}
        initialSubView="internal"
      />
    );

    const internalCardMatch = internalHtml.match(
      /<div data-testid="threat-internal-header-card"[\s\S]*?<\/div><\/div><\/div>/
    );
    expect(internalCardMatch).not.toBeNull();
    const internalCard = internalCardMatch![0];
    expect(internalCard).toContain('flex flex-col gap-3 min-w-0');
    expect(internalCard).toContain('flex flex-wrap items-center gap-2 w-full min-w-0 pt-1');
    expect(internalCard).not.toContain('lg:flex-row');
    expect(internalCard).not.toContain('flex-wrap items-center gap-2 shrink-0');
    expect(internalCard).toContain('UniFi Clients');
    expect(internalCard).toContain('UniFi Flows / IPS');
    expect(internalCard).toContain('UniFi Firewall');
    expect(internalCard).toContain('UniFi Network &amp; ZBF');
    expect(internalCard).toContain('LAN Device Baseline');
    expect(internalCard).toContain('Manage SIEM');

    const externalHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={makeDetail()}
        runs={[makeRun()]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="external"
      />
    );

    const externalCardMatch = externalHtml.match(
      /<div data-testid="threat-external-header-card"[\s\S]*?<\/div><\/div><\/div>/
    );
    expect(externalCardMatch).not.toBeNull();
    const externalCard = externalCardMatch![0];
    expect(externalCard).toContain('flex flex-col gap-3 min-w-0');
    expect(externalCard).toContain('flex flex-wrap items-center gap-2 w-full min-w-0 pt-1');
    expect(externalCard).not.toContain('lg:flex-row');
    expect(externalCard).not.toContain('flex-wrap items-center gap-2 shrink-0');
  });

  it('collapses resolved, mitigated, and non-urgent items behind default-closed zippies across all Threat & Zero Trust tabs', () => {
    const run = makeRun();
    run.geminiBriefJson = JSON.stringify({
      overallSeverity: 'HIGH',
      intrusionVerdict: 'SUSPECTED_INTRUSION',
      executiveSummary: 'Urgent origin breach requires review; routine scanners mitigated.',
      zeroTrustAssessment: 'Hidden background Zero Trust essay even on active run.',
      internalNetworkAssessment: 'Hidden background Internal LAN essay even on active run.',
      attackCampaigns: [
        {
          name: 'Urgent External Exploit Burst',
          severity: 'HIGH',
          sourceLayers: ['CLOUDFLARE'],
          countEstimate: 42,
          pattern: 'Direct API auth exploit attempts.',
          targetHosts: ['wsh.panoramadr.com'],
          sampleRayIds: ['ray-high-1'],
        },
        {
          name: 'Routine Low-Priority External Scanner',
          severity: 'LOW',
          sourceLayers: ['CLOUDFLARE'],
          countEstimate: 12,
          pattern: 'Generic bot crawl.',
          targetHosts: ['parakith.com'],
          sampleRayIds: ['ray-low-1'],
        },
        {
          name: 'Routine Low-Priority Internal Broadcast',
          severity: 'LOW',
          sourceLayers: ['UNIFI'],
          countEstimate: 8,
          pattern: 'Benign mDNS chatter.',
          targetHosts: ['wsh'],
          sampleRayIds: [],
        },
      ],
      recommendedActions: [
        {
          priority: 'IMMEDIATE',
          surface: 'CLOUDFLARE_WAF',
          action: 'Challenge urgent external exploit source',
          rationale: 'Active high-severity probing.',
        },
        {
          priority: 'MONITOR',
          surface: 'CLOUDFLARE_WAF',
          action: 'Keep monitoring low external bot noise',
          rationale: 'Routine background scan.',
        },
        {
          priority: 'SOON',
          surface: 'INTERNAL_UNIFI',
          action: 'Audit unexpected internal SSH attempt',
          rationale: 'Unrecognized LAN source.',
        },
        {
          priority: 'LONG_TERM',
          surface: 'INTERNAL_UNIFI',
          action: 'Periodic quarterly VLAN documentation review',
          rationale: 'Non-urgent hygiene task.',
        },
      ],
    });
    run.publicEdgeSummaryJson = JSON.stringify({
      capturedAt: '2026-11-29T12:00:00Z',
      overallStatus: 'SEVERE_ABUSE',
      hostnames: ['www.parakith.com'],
      totalRequests: 400,
      normalPublicRequests: 320,
      droppedBotNoiseRequests: 60,
      droppedBotNoiseActors: 3,
      optInPostCount: 20,
      optIn400Count: 20,
      optIn5xxCount: 0,
      healthSigned200Count: 40,
      healthUnauth404Count: 2,
      injectionAttemptCount: 0,
      abuseFlags: [
        {
          code: 'PARAKITH_D1_OPTIN_FLOOD',
          severity: 'SEVERE',
          title: 'Severe Parakith Opt-In Flood',
          detail: '20 abusive POST requests.',
          actorIp: '203.0.113.88',
          host: 'www.parakith.com',
          hitCount: 20,
          samplePaths: ['POST /api/opt-in'],
          sampleRayIds: ['ray-sev-1'],
        },
        {
          code: 'PARAKITH_HEALTH_UNAUTH_PROBE',
          severity: 'ADVISORY',
          title: 'Low-Priority Unauth Health Probe',
          detail: 'Stealth 404 served safely.',
          actorIp: '203.0.113.19',
          host: 'www.parakith.com',
          hitCount: 2,
          samplePaths: ['/api/health'],
          sampleRayIds: ['ray-adv-2'],
        },
      ],
      topAbuseActors: [],
    });

    const parsedZt = JSON.parse(run.zeroTrustSummaryJson || '{}');
    parsedZt.attachedAccessPolicies = [
      {
        appUid: 'app-wsh',
        appName: 'WSH',
        appDomain: 'wsh.panoramadr.com',
        policyId: 'pol-broad',
        policyName: 'Overbroad Wildcard Policy',
        decision: 'allow',
        precedence: 1,
        reusable: false,
        sessionDuration: '24h',
        emailCount: 0,
        emails: [],
        broadRules: ['everyone'],
      },
      {
        appUid: 'app-wsh',
        appName: 'WSH',
        appDomain: 'wsh.panoramadr.com',
        policyId: 'pol-scoped',
        policyName: 'Clean Scoped Family Policy',
        decision: 'allow',
        precedence: 2,
        reusable: true,
        sessionDuration: '730h',
        emailCount: 2,
        emails: ['approved@example.com'],
        broadRules: [],
      },
    ];
    run.zeroTrustSummaryJson = JSON.stringify(parsedZt);

    const findings: ThreatFindingRow[] = [
      makeHighFinding(),
      {
        ...makeHighFinding(),
        id: 'f-ext-resolved',
        title: 'Already Resolved External Finding',
        disposition: 'RESOLVED',
      },
      {
        ...makeHighFinding(),
        id: 'f-int-active',
        sourceLayer: 'UNIFI',
        ruleId: 'UNIFI_ROGUE_LAN_CLIENT',
        severity: 'HIGH',
        title: 'Active Urgent Rogue LAN Device',
        disposition: 'ACTIVE',
      },
      {
        ...makeHighFinding(),
        id: 'f-int-resolved',
        sourceLayer: 'UNIFI',
        ruleId: 'UNIFI_INFO_EVENT',
        severity: 'LOW',
        title: 'Resolved Low Internal Telemetry',
        disposition: 'RESOLVED',
      },
    ];

    const detail: ThreatRunDetailDto = { run, findings };

    // 1. Triage & Brief: domain essays & non-urgent advisories collapsed even when active threats exist
    const overviewHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="overview"
      />
    );
    expect(overviewHtml).toContain('data-testid="toggle-domain-assessments"');
    expect(overviewHtml).not.toContain('Hidden background Zero Trust essay even on active run.');
    expect(overviewHtml).toContain('Challenge urgent external exploit source');
    expect(overviewHtml).not.toContain('Keep monitoring low external bot noise');

    // 2. External tab: urgent finding/campaign/action visible; resolved/low items behind collapsed zippies
    const externalHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="external"
      />
    );
    expect(externalHtml).toContain('Untrusted Origin Response on Strict Private Route');
    expect(externalHtml).toContain('data-testid="external-nonurgent-findings-zippy"');
    expect(externalHtml).not.toContain('Already Resolved External Finding');
    expect(externalHtml).toContain('Urgent External Exploit Burst');
    expect(externalHtml).toContain('data-testid="external-nonurgent-campaigns-zippy"');
    expect(externalHtml).not.toContain('Routine Low-Priority External Scanner');
    expect(externalHtml).toContain('Challenge urgent external exploit source');
    expect(externalHtml).toContain('data-testid="external-nonurgent-actions-zippy"');
    expect(externalHtml).not.toContain('Keep monitoring low external bot noise');

    // 3. Internal tab: urgent finding/action visible; low campaign, resolved finding & long-term action collapsed
    const internalHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="internal"
      />
    );
    expect(internalHtml).toContain('Active Urgent Rogue LAN Device');
    expect(internalHtml).toContain('data-testid="internal-nonurgent-findings-zippy"');
    expect(internalHtml).not.toContain('Resolved Low Internal Telemetry');
    expect(internalHtml).toContain('data-testid="internal-nonurgent-campaigns-zippy"');
    expect(internalHtml).not.toContain('Routine Low-Priority Internal Broadcast');
    expect(internalHtml).toContain('Audit unexpected internal SSH attempt');
    expect(internalHtml).toContain('data-testid="internal-nonurgent-actions-zippy"');
    expect(internalHtml).not.toContain('Periodic quarterly VLAN documentation review');

    // 4. Public Edge tab: SEVERE abuse visible; ADVISORY collapsed behind zippy
    const publicEdgeHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="public_edge"
      />
    );
    expect(publicEdgeHtml).toContain('Severe Parakith Opt-In Flood');
    expect(publicEdgeHtml).toContain('data-testid="public-edge-advisories-zippy"');
    expect(publicEdgeHtml).not.toContain('Low-Priority Unauth Health Probe');

    // 5. Allowlist tab: PENDING email & broad-rule policy visible; APPROVED email & clean scoped policy collapsed
    const allowlistHtml = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={vi.fn()}
        onEscalateRunToCarbon={vi.fn()}
        onSelectRunId={vi.fn()}
        onRefreshAll={vi.fn()}
        onNavigateToSettings={vi.fn()}
        initialSubView="allowlist"
        quarantinedAccessEmails={[
          {
            email: 'pending-user@example.com',
            status: 'PENDING',
            policyGrantsJson: '[]',
            firstSeenAt: '2026-11-29T10:00:00Z',
            lastSeenAt: '2026-11-29T10:00:00Z',
          },
          {
            email: 'already-approved@example.com',
            status: 'APPROVED',
            policyGrantsJson: '[]',
            firstSeenAt: '2026-11-20T10:00:00Z',
            lastSeenAt: '2026-11-29T10:00:00Z',
          },
        ]}
      />
    );
    expect(allowlistHtml).toContain('pending-user@example.com');
    expect(allowlistHtml).toContain('data-testid="allowlist-resolved-quarantine-zippy"');
    expect(allowlistHtml).not.toContain('already-approved@example.com');
    expect(allowlistHtml).toContain('Overbroad Wildcard Policy');
    expect(allowlistHtml).toContain('data-testid="allowlist-scoped-policies-zippy"');
    expect(allowlistHtml).not.toContain('Clean Scoped Family Policy');
  });
});
