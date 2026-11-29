import readline from 'node:readline';
import { instancesDomain } from './domains/instances.ts';
import { devServersDomain } from './domains/devServers.ts';
import { compositionDomain } from './domains/composition.ts';
import { diagnosticsDomain } from './domains/diagnostics.ts';
import { agentDomain } from './domains/agent.ts';
import type { McpToolDefinition, SreToolDomain } from './types/ipc.ts';

/**
 * Extensible Domain Registry for PanoramaSRE MCP Tools.
 * Future non-prod operational domains can be registered here by adding a new `SreToolDomain`.
 */
export const REGISTERED_DOMAINS: SreToolDomain[] = [
  instancesDomain,
  devServersDomain,
  compositionDomain,
  diagnosticsDomain,
  agentDomain,
];

export function getAllRegisteredTools(): McpToolDefinition[] {
  const tools: McpToolDefinition[] = [];
  for (const domain of REGISTERED_DOMAINS) {
    for (const tool of domain.tools) {
      tools.push(tool);
    }
  }
  return tools;
}

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

function sendJsonRpc(payload: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

export async function handleJsonRpcMessage(msg: JsonRpcRequest): Promise<Record<string, unknown> | null> {
  const { id, method, params } = msg;

  // Notifications (no id) require no response
  if (id === undefined) {
    return null;
  }

  try {
    switch (method) {
      case 'initialize': {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: {
              tools: {},
              resources: {},
              prompts: {},
            },
            serverInfo: {
              name: 'panorama-sre',
              version: '1.1.1',
            },
          },
        };
      }

      case 'resources/list': {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            resources: [
              {
                uri: 'panoramasre://handoffs/open',
                name: 'Open Otto AI SRE Antigravity Handoffs',
                description:
                  'Live secret-scrubbed handoff packets queued from PanoramaSRE Otto AI SRE (incident RCAs, verified/failed upgrade worktrees, and detection defects).',
                mimeType: 'application/json',
              },
              {
                uri: 'panoramasre://agent/status',
                name: 'Otto AI SRE Live Control-Plane Status',
                description:
                  'Read-only Otto lifecycle phase, burn-in/kill-switch posture, pending L3 approvals, open handoff count, and workstation resource guardrails.',
                mimeType: 'application/json',
              },
            ],
          },
        };
      }

      case 'resources/read': {
        const uri = String(params?.uri || '');
        const targetToolName =
          uri === 'panoramasre://handoffs/open'
            ? 'sre_agent_handoffs'
            : uri === 'panoramasre://agent/status'
            ? 'sre_agent_status'
            : null;
        if (!targetToolName) {
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32602,
              message: `Unknown PanoramaSRE resource URI: '${uri}'`,
            },
          };
        }
        const targetTool = getAllRegisteredTools().find((t) => t.name === targetToolName);
        if (!targetTool) {
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32603,
              message: `Backing tool '${targetToolName}' not registered`,
            },
          };
        }
        const data = await targetTool.handler(
          uri === 'panoramasre://handoffs/open' ? { status: 'OPEN', limit: 20 } : {}
        );
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: 'application/json',
                text: JSON.stringify(data, null, 2),
              },
            ],
          },
        };
      }

      case 'prompts/list': {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            prompts: [
              {
                name: 'otto_handoff',
                description:
                  'Pull an open Otto AI SRE MCP handoff packet (with scrubbed RCA, unified diff, and trace) from PanoramaSRE to kick off an Antigravity investigation or fix.',
                arguments: [
                  {
                    name: 'handoff_id',
                    description: 'Optional specific handoff ID (e.g. handoff-1234abcd). Defaults to the newest open handoff.',
                    required: false,
                  },
                ],
              },
            ],
          },
        };
      }

      case 'prompts/get': {
        const promptName = String(params?.name || '');
        if (promptName !== 'otto_handoff') {
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32602,
              message: `Unknown PanoramaSRE prompt: '${promptName}'`,
            },
          };
        }
        const promptArgs = (params?.arguments as Record<string, unknown>) || {};
        const requestedId =
          typeof promptArgs.handoff_id === 'string' && promptArgs.handoff_id.trim()
            ? promptArgs.handoff_id.trim()
            : '';

        const handoffTool = getAllRegisteredTools().find((t) => t.name === 'sre_agent_handoffs');
        let contextBlock = 'Use sre_agent_handoffs({ status: "OPEN" }) to retrieve open Otto handoff packets.';
        if (handoffTool) {
          try {
            const payload = (await handoffTool.handler({ status: 'OPEN', limit: 20 })) as {
              handoffs?: {
                handoffs?: Array<Record<string, unknown>>;
                packets?: Array<Record<string, unknown>>;
              };
            };
            const packets = Array.isArray(payload?.handoffs?.handoffs)
              ? payload.handoffs.handoffs
              : Array.isArray(payload?.handoffs?.packets)
              ? payload.handoffs.packets
              : [];
            const chosen = requestedId
              ? packets.find((p) => String(p.id || '') === requestedId) || packets[0]
              : packets[0];
            if (chosen) {
              contextBlock = `Inbound Otto MCP Handoff Packet:\n\`\`\`json\n${JSON.stringify(chosen, null, 2)}\n\`\`\``;
            } else {
              contextBlock = 'No OPEN Otto handoff packets were found in PanoramaSRE.';
            }
          } catch (err) {
            contextBlock = `Unable to pre-fetch handoff packet (${(err as Error).message}). Call sre_agent_handoffs directly.`;
          }
        }

        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: 'Otto AI SRE inbound handoff context for Antigravity',
            messages: [
              {
                role: 'user',
                content: {
                  type: 'text',
                  text: `Review and work on this inbound Otto AI SRE handoff${requestedId ? ` (${requestedId})` : ''}. Inspect any referenced trace via sre_agent_traces if helpful, explain what is directly actionable in the target workspace, and propose or implement the fix.\n\n${contextBlock}`,
                },
              },
            ],
          },
        };
      }

      case 'ping': {
        return {
          jsonrpc: '2.0',
          id,
          result: {},
        };
      }

      case 'tools/list': {
        const tools = getAllRegisteredTools().map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
        }));
        return {
          jsonrpc: '2.0',
          id,
          result: {
            tools,
          },
        };
      }

      case 'tools/call': {
        const toolName = String(params?.name || '');
        const toolArgs = (params?.arguments as Record<string, unknown>) || {};
        const tool = getAllRegisteredTools().find((t) => t.name === toolName);

        if (!tool) {
          return {
            jsonrpc: '2.0',
            id,
            result: {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `Unknown PanoramaSRE MCP tool: '${toolName}'`,
                },
              ],
            },
          };
        }

        try {
          const output = await tool.handler(toolArgs);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              isError: false,
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(output, null, 2),
                },
              ],
            },
          };
        } catch (toolErr) {
          return {
            jsonrpc: '2.0',
            id,
            result: {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `PanoramaSRE MCP tool '${toolName}' failed: ${(toolErr as Error).message}`,
                },
              ],
            },
          };
        }
      }

      default: {
        return {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32601,
            message: `Method not found: ${method}`,
          },
        };
      }
    }
  } catch (err) {
    return {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32603,
        message: `Internal error: ${(err as Error).message}`,
      },
    };
  }
}

export function startMcpStdioServer(): void {
  const rl = readline.createInterface({
    input: process.stdin,
    terminal: false,
  });

  rl.on('line', async (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    try {
      const parsed = JSON.parse(trimmed) as JsonRpcRequest;
      const response = await handleJsonRpcMessage(parsed);
      if (response) {
        sendJsonRpc(response);
      }
    } catch (err) {
      sendJsonRpc({
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32700,
          message: `Parse error: ${(err as Error).message}`,
        },
      });
    }
  });
}

// Start stdio server when executed directly
if (process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('src/index.ts')) {
  startMcpStdioServer();
}
