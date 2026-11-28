import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { ThreatIntelView } from '../../components/security/ThreatIntelView';
import { OttoDefensePanel } from '../../components/agent/OttoDefensePanel';
import {
  computeActionableSecuritySummary,
  getFindingDisposition,
  isFindingActionable,
} from '../threat-actionability';
import type {
  OttoDefenseOverviewDto,
  PublicEdgeHygieneSummaryDto,
  ThreatAuditRunRow,
  ThreatFindingRow,
  ThreatRunDetailDto,
} from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn().mockResolvedValue([]),
}));

vi.mock('@tauri-apps/plugin-opener', () => ({
  openUrl: vi.fn().mockResolvedValue(undefined),
}));

function makeFinding(overrides: Partial<ThreatFindingRow> = {}): ThreatFindingRow {
  return {
    id: 'f-revamp-1',
    runId: 'run-revamp-1',
    sourceLayer: 'CLOUDFLARE',
    ruleId: 'SECRET_EXPLOIT_PROBE',
    severity: 'LOW',
    category: 'HTTP_ATTACK',
    title: 'Stack-Relevant Secret/Exploit Probing (12 hits)',
    summary: 'Adjudicated heuristic finding.',
    host: 'wsh.panoramadr.com',
    actorIp: '198.51.100.77',
    actorAsn: '14061',
    rayIdsJson: '["ray-1"]',
    evidenceJson: '{}',
    createdAt: '2026-11-28T21:00:00Z',
    disposition: 'ACTIVE',
    ...overrides,
  };
}

function makePublicEdgeSummary(
  overrides: Partial<PublicEdgeHygieneSummaryDto> = {}
): PublicEdgeHygieneSummaryDto {
  return {
    capturedAt: '2026-11-28T21:00:00Z',
    overallStatus: 'SEVERE_ABUSE',
    hostnames: ['www.parakith.com'],
    totalRequests: 112,
    normalPublicRequests: 80,
    droppedBotNoiseRequests: 17,
    droppedBotNoiseActors: 2,
    optInPostCount: 15,
    optIn400Count: 15,
    optIn5xxCount: 0,
    healthSigned200Count: 75,
    healthUnauth404Count: 0,
    injectionAttemptCount: 0,
    abuseFlags: [
      {
        code: 'PARAKITH_D1_OPTIN_FLOOD',
        severity: 'SEVERE',
        title: 'Parakith D1 Opt-In Write Flood (15 POSTs, 0 5xx)',
        detail:
          'IP 203.0.113.55 (AS14061 DigitalOcean, US) sent 15 POST requests to /api/opt-in on www.parakith.com.',
        actorIp: '203.0.113.55',
        actorAsn: '14061',
        host: 'www.parakith.com',
        hitCount: 15,
        samplePaths: ['POST /api/opt-in'],
        sampleRayIds: ['ray-flood-1'],
      },
    ],
    topAbuseActors: [],
    ...overrides,
  };
}

function makeRun(
  telemetryStatus: 'FULL_RAY_PROOF' | 'TELEMETRY_PARTIAL' = 'FULL_RAY_PROOF',
  publicEdge: PublicEdgeHygieneSummaryDto = makePublicEdgeSummary()
): ThreatAuditRunRow {
  return {
    id: 'run-revamp-1',
    triggerSource: 'scheduled',
    windowStart: '2026-11-28T15:00:00Z',
    windowEnd: '2026-11-28T21:00:00Z',
    windowHours: 6,
    startedAt: '2026-11-28T21:00:00Z',
    completedAt: '2026-11-28T21:01:00Z',
    status: 'COMPLETED',
    overallSeverity: 'LOW',
    intrusionVerdict: 'NO_EVIDENCE',
    escalatedToTier2: false,
    collectorStatusesJson: JSON.stringify({
      cloudflare: 'Connected',
      unifi: 'Connected',
      wshAuth: 'Connected',
    }),
    zonesSummaryJson: '[]',
    zeroTrustSummaryJson: JSON.stringify({
      accessAppCount: 1,
      accessAllowed: 2,
      accessDenied: 0,
      tunnels: [],
      auditMutations: 0,
      identityTelemetryHealth: {
        status: telemetryStatus,
        cfAccessPoliciesOk: true,
        cfAccessLogsOk: true,
        panoramaAuthOk: telemetryStatus === 'FULL_RAY_PROOF',
        lighttpdCfAccessAuditPresent: telemetryStatus === 'FULL_RAY_PROOF',
        lighttpdCfAccessEntriesCount: telemetryStatus === 'FULL_RAY_PROOF' ? 42 : 0,
        cachedSessionProofsCount: 4,
        degradedReasons:
          telemetryStatus === 'TELEMETRY_PARTIAL'
            ? ['WSH PanoramaAuth SQLite telemetry unavailable']
            : [],
      },
    }),
    internalSummaryJson: JSON.stringify({
      unifiDevicesTotal: 4,
      unifiOfflineDevices: [],
      unifiClientsTotal: 12,
      newUnknownLanMacs: [],
      unifiPoliciesTotal: 10,
      panoramaAuthAvailable: telemetryStatus === 'FULL_RAY_PROOF',
      panoramaAuthAnomalies: 0,
      sshAnomalyCount: 0,
      unifiSiemCefEvents: 0,
      unifiCefSecurityAlerts: 0,
    }),
    publicEdgeSummaryJson: JSON.stringify(publicEdge),
  };
}

describe('Threat Detection Revamp v2 — Actionability, Public Edge Isolation & Live Egress Guard', () => {
  it('treats AUTO_SUPPRESSED_FP and DETECTION_DEFECT_SUSPECTED as non-actionable with zero red intrusion badge', () => {
    const fpFinding = makeFinding({
      id: 'f-fp',
      severity: 'HIGH',
      disposition: 'AUTO_SUPPRESSED_FP',
      resolutionNote: 'AI Adjudication (FALSE_POSITIVE_BENIGN): Benign health probe',
    });
    const defectFinding = makeFinding({
      id: 'f-defect',
      severity: 'HIGH',
      disposition: 'DETECTION_DEFECT_SUSPECTED',
      resolutionNote: 'AI Adjudication (DETECTION_DEFECT_SUSPECTED): Rule matched static path',
    });

    expect(getFindingDisposition(fpFinding)).toBe('AUTO_SUPPRESSED_FP');
    expect(getFindingDisposition(defectFinding)).toBe('DETECTION_DEFECT_SUSPECTED');
    expect(isFindingActionable(fpFinding)).toBe(false);
    expect(isFindingActionable(defectFinding)).toBe(false);

    const summary = computeActionableSecuritySummary({
      latestRun: makeRun(),
      findings: [fpFinding, defectFinding],
      actors: [],
      wafRules: [],
    });
    expect(summary.totalActionable).toBe(0);
    expect(summary.sidebarBadge.count).toBe(0);
    expect(summary.sidebarBadge.severity).toBeNull();
  });

  it('renders isolated Public Edge (Parakith) sub-tab with Cloudflare WAF actions and IdentityTelemetryHealth chip', () => {
    const run = makeRun('FULL_RAY_PROOF');
    const detail: ThreatRunDetailDto = { run, findings: [] };

    const html = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={async () => {}}
        onEscalateRunToCarbon={async () => {}}
        onSelectRunId={async () => {}}
        onRefreshAll={async () => {}}
        onNavigateToSettings={() => {}}
        initialSubView="public_edge"
        onStageWafDefense={async () => {}}
        onAskOtto={() => {}}
      />
    );

    expect(html).toContain('Public Edge (Parakith)');
    expect(html).toContain('Public Edge Hygiene — parakith.com (Cloudflare Pages + D1)');
    expect(html).toContain('Track 2 · $0 LLM · Isolated From Core Intrusion Posture');
    expect(html).toContain('Signed /api/health (HMAC)');
    expect(html).toContain('Dropped Bot Noise ($0 LLM)');
    expect(html).toContain('Parakith D1 Opt-In Write Flood (15 POSTs, 0 5xx)');
    expect(html).toContain('Stage WAF Challenge (60m)');
    expect(html).toContain('Stage WAF Block');
    expect(html).toContain('Ask Otto');
    expect(html).toContain('CF-Ray Origin Proof ✓');
    expect(html).toContain('30d cache: 4');
  });

  it('renders TELEMETRY_PARTIAL badge explicitly when WSH PanoramaAuth is offline', () => {
    const run = makeRun('TELEMETRY_PARTIAL');
    const detail: ThreatRunDetailDto = {
      run,
      findings: [
        makeFinding({
          id: 'f-bug-1',
          disposition: 'DETECTION_DEFECT_SUSPECTED',
          resolutionNote: 'AI flagged detection bug',
        }),
        makeFinding({
          id: 'f-fp-1',
          disposition: 'AUTO_SUPPRESSED_FP',
          resolutionNote: 'AI auto-suppressed FP',
        }),
      ],
    };

    const html = renderToStaticMarkup(
      <ThreatIntelView
        latestDetail={detail}
        runs={[run]}
        settings={null}
        isRunningAudit={false}
        onRunAuditNow={async () => {}}
        onEscalateRunToCarbon={async () => {}}
        onSelectRunId={async () => {}}
        onRefreshAll={async () => {}}
        onNavigateToSettings={() => {}}
        initialSubView="external"
      />
    );

    expect(html).toContain('Telemetry Partial');
  });

  it('renders live L4-06 cellular-failover egress guard details in OttoDefensePanel', () => {
    const overview: OttoDefenseOverviewDto = {
      exposureProfile: {
        strictPrivateHosts: ['wsh.panoramadr.com'],
        publicWebHosts: ['parakith.com', 'www.parakith.com'],
        apexMonitorHosts: ['panoramadr.com'],
        activeBasePaths: ['/auth', '/spendy'],
        lanOnlyAppliances: ['ui.panoramadr.com'],
        zeroWanPortForwards: true,
        wshStackSummary: 'cloudflared -> Lighttpd -> Next.js 16',
        publicWebStackSummary: 'Cloudflare Pages + D1',
      },
      activeLeases: [],
      leaseHistory: [],
      droppedNoise24h: {
        totalEvents: 0,
        totalRequests: 0,
        absentStack: 0,
        edgeBlockedZeroOrigin: 0,
        static404Crawler: 0,
        wanDefaultDeny: 0,
      },
      recentDroppedNoise: [],
      defenseProposals: [],
      cfConfigured: true,
      liveEgressGuard: {
        activeIps: ['76.25.246.157', '172.58.100.10'],
        protectedCarrierAsns: ['7922', '21928'],
        sources: [
          {
            ip: '172.58.100.10',
            source: 'Cloudflare Tunnel /connections',
            uplinkLabel: 'WSH Active Tunnel Uplink',
          },
        ],
        capturedAt: '2026-11-28T21:00:00Z',
        ttlSeconds: 300,
        cellularFailoverAware: true,
      },
    };

    const html = renderToStaticMarkup(
      <OttoDefensePanel
        overview={overview}
        isLoading={false}
        onRefreshDefense={async () => {}}
        onRefreshOtto={async () => {}}
        onInspectTrace={() => {}}
        onDecideProposal={async () => {}}
      />
    );

    expect(html).toContain('Home WAN &amp; Family Access Protected ✓');
    expect(html).toContain('WAN1 Comcast + Port 2 WAN2 T-Mobile Failover');
    expect(html).toContain('76.25.246.157, 172.58.100.10');
    expect(html).toContain('AS7922, AS21928');
    expect(html).toContain('300s TTL');
  });
});
