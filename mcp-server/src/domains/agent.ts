import { callSrePipe } from '../client/pipeClient.ts';
import { ensurePanoramaSreRunning } from '../client/discovery.ts';
import type { SreToolDomain } from '../types/ipc.ts';

/**
 * Strictly read-only Otto AI SRE observability & handoff domain.
 * Zero approval, execution, or policy-mutation tools are exposed over MCP.
 */
export const agentDomain: SreToolDomain = {
  domainId: 'otto_agent_observability',
  description:
    'Read-only observability for Otto AI SRE: live lifecycle status, scrubbed Antigravity handoff packets (Incident RCA, Detection-Defect Bugs, Failed Upgrades), and verbose execution/deep-thinking traces.',
  tools: [
    {
      name: 'sre_agent_status',
      description:
        'Reads live Otto AI SRE control-plane status (read-only): lifecycle phase, kill-switch, circuit breaker, active post-deploy soak sessions, pending L3 approval count, open Antigravity handoffs, verified patches ready per app, Suricata SSH SYN budget, and workstation resource guardrails.',
      inputSchema: {
        type: 'object',
        properties: {
          instance: {
            type: 'string',
            description:
              'Target PanoramaSRE instance selector ("auto", "installed", "dev", or "sre-<pid>").',
            default: 'auto',
          },
        },
        required: [],
      },
      handler: async (args) => {
        const selector = typeof args.instance === 'string' ? args.instance : 'auto';
        const ensured = await ensurePanoramaSreRunning(selector);
        if (!ensured.instance) {
          throw new Error(ensured.error || 'Unable to connect to or launch PanoramaSRE.');
        }

        const status = await callSrePipe<unknown>(
          ensured.instance.lease,
          'agent.status',
          {},
          { timeoutMs: 10000 }
        );

        return {
          handledByInstance: {
            instanceId: ensured.instance.ping.instanceId,
            pid: ensured.instance.ping.pid,
            channel: ensured.instance.ping.channel,
          },
          agentStatus: status,
        };
      },
    },
    {
      name: 'sre_agent_handoffs',
      description:
        'Lists secret-scrubbed Antigravity IDE handoff packets from Otto AI SRE (read-only): Detection-Defect Bug diagnostics, Failed Worktree Upgrade verifications, and Incident RCA packets with scrubbed logs and unified diffs.',
      inputSchema: {
        type: 'object',
        properties: {
          status: {
            type: 'string',
            description: 'Optional status filter: "OPEN", "ACKNOWLEDGED", or "RESOLVED".',
            enum: ['OPEN', 'ACKNOWLEDGED', 'RESOLVED'],
          },
          category: {
            type: 'string',
            description:
              'Optional category filter (e.g., "DETECTION_DEFECT_SUSPECTED", "FAILED_UPGRADE", "INCIDENT_RCA").',
          },
          appSlug: {
            type: 'string',
            description: 'Optional application slug filter (e.g., "biomed", "spendy", "auth").',
          },
          limit: {
            type: 'number',
            description: 'Maximum number of handoff packets to return (default 20, max 50).',
            default: 20,
          },
          instance: {
            type: 'string',
            description:
              'Target PanoramaSRE instance selector ("auto", "installed", "dev", or "sre-<pid>").',
            default: 'auto',
          },
        },
        required: [],
      },
      handler: async (args) => {
        const selector = typeof args.instance === 'string' ? args.instance : 'auto';
        const ensured = await ensurePanoramaSreRunning(selector);
        if (!ensured.instance) {
          throw new Error(ensured.error || 'Unable to connect to or launch PanoramaSRE.');
        }

        const params: Record<string, unknown> = {};
        if (typeof args.status === 'string' && args.status.trim() !== '') {
          params.status = args.status.trim();
        }
        if (typeof args.category === 'string' && args.category.trim() !== '') {
          params.category = args.category.trim();
        }
        if (typeof args.appSlug === 'string' && args.appSlug.trim() !== '') {
          params.appSlug = args.appSlug.trim();
        }
        if (typeof args.limit === 'number') {
          params.limit = args.limit;
        }

        const result = await callSrePipe<unknown>(
          ensured.instance.lease,
          'agent.handoffs',
          params,
          { timeoutMs: 12000 }
        );

        return {
          handledByInstance: {
            instanceId: ensured.instance.ping.instanceId,
            pid: ensured.instance.ping.pid,
            channel: ensured.instance.ping.channel,
          },
          handoffs: result,
        };
      },
    },
    {
      name: 'sre_agent_traces',
      description:
        'Retrieves secret-scrubbed Otto AI SRE execution and Gemini Deep-Thinking traces (read-only). Pass traceRunId for the full ordered step timeline & native thought summaries, or omit traceRunId to list recent runs (optionally filtered to failures).',
      inputSchema: {
        type: 'object',
        properties: {
          traceRunId: {
            type: 'string',
            description: 'Specific trace run ID to inspect in full detail (including ordered steps and native thought rundowns).',
          },
          domain: {
            type: 'string',
            description: 'Optional domain filter when listing traces (e.g., "UPGRADE", "DEFENSE", "HEAL", "CONVERSATION").',
          },
          onlyFailures: {
            type: 'boolean',
            description: 'When listing traces, set true to return only FAILED/BLOCKED/ERROR runs.',
            default: false,
          },
          limit: {
            type: 'number',
            description: 'Maximum trace runs to list when traceRunId is omitted (default 15, max 50).',
            default: 15,
          },
          instance: {
            type: 'string',
            description:
              'Target PanoramaSRE instance selector ("auto", "installed", "dev", or "sre-<pid>").',
            default: 'auto',
          },
        },
        required: [],
      },
      handler: async (args) => {
        const selector = typeof args.instance === 'string' ? args.instance : 'auto';
        const ensured = await ensurePanoramaSreRunning(selector);
        if (!ensured.instance) {
          throw new Error(ensured.error || 'Unable to connect to or launch PanoramaSRE.');
        }

        const params: Record<string, unknown> = {};
        if (typeof args.traceRunId === 'string' && args.traceRunId.trim() !== '') {
          params.traceRunId = args.traceRunId.trim();
        }
        if (typeof args.domain === 'string' && args.domain.trim() !== '') {
          params.domain = args.domain.trim();
        }
        if (typeof args.onlyFailures === 'boolean') {
          params.onlyFailures = args.onlyFailures;
        }
        if (typeof args.limit === 'number') {
          params.limit = args.limit;
        }

        const result = await callSrePipe<unknown>(
          ensured.instance.lease,
          'agent.traces',
          params,
          { timeoutMs: 12000 }
        );

        return {
          handledByInstance: {
            instanceId: ensured.instance.ping.instanceId,
            pid: ensured.instance.ping.pid,
            channel: ensured.instance.ping.channel,
          },
          traces: result,
        };
      },
    },
  ],
};
