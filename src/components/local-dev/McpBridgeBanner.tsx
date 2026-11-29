import React, { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { McpBridgeStatus, OttoHandoffPacketRow } from '../../lib/types';
import {
  Activity,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Radio,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { formatRelativeTime } from '../../lib/formatters';

interface McpBridgeBannerProps {
  status: McpBridgeStatus | null;
  onRefresh?: () => void;
  onInspectTrace?: (traceRunId: string) => void;
}

export const McpBridgeBanner: React.FC<McpBridgeBannerProps> = ({
  status,
  onRefresh,
  onInspectTrace,
}) => {
  const [expanded, setExpanded] = useState(false);
  const [resolvingId, setResolvingId] = useState<string | null>(null);

  if (!status) {
    return null;
  }

  const isOnline = status.isOnline;
  const channelLabel =
    status.channel === 'installed'
      ? 'Release'
      : status.channel === 'dev'
      ? 'Pre-Release (Dev)'
      : 'Portable';
  const lastAction = status.lastAction;
  const handoffs: OttoHandoffPacketRow[] = status.recentHandoffs ?? [];
  const openHandoffs = status.pendingHandoffsCount ?? handoffs.filter((h) => h.status === 'OPEN').length;

  const handleResolveHandoff = async (id: string) => {
    setResolvingId(id);
    try {
      await invoke('resolve_otto_handoff_packet', { id, status: 'RESOLVED' });
      onRefresh?.();
    } catch (err) {
      console.error('Failed to resolve handoff packet:', err);
    } finally {
      setResolvingId(null);
    }
  };

  return (
    <div className="rounded-2xl border border-slate-200/90 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm p-4.5 transition-all tabular-nums space-y-3">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        {/* Left: Identity and Transport */}
        <div className="flex items-center gap-3">
          <div
            className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border ${
              isOnline
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-400'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-700 dark:text-rose-400'
            }`}
          >
            <Bot className="w-5 h-5" />
          </div>

          <div>
            <div className="flex items-center gap-2">
              <span className="font-semibold text-slate-900 dark:text-slate-100 text-sm">
                Antigravity Agent MCP Bridge
              </span>
              <span
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold tracking-wide border ${
                  isOnline
                    ? 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-400 border-emerald-500/30'
                    : 'bg-rose-500/15 text-rose-800 dark:text-rose-400 border-rose-500/30'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    isOnline ? 'bg-emerald-600 dark:bg-emerald-400 animate-pulse' : 'bg-rose-600 dark:bg-rose-400'
                  }`}
                />
                {isOnline ? 'ONLINE' : 'OFFLINE'}
              </span>

              {status.isPrimaryElected && (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium bg-indigo-500/10 text-indigo-700 dark:text-indigo-300 border border-indigo-500/20">
                  Primary Elected
                </span>
              )}
            </div>

            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300">PID {status.pid}</span>
              <span>•</span>
              <span>
                Channel: <span className="font-medium text-slate-700 dark:text-slate-300">{channelLabel}</span>
              </span>
              <span>•</span>
              <span>
                Transport: <span className="font-medium text-slate-700 dark:text-slate-300">Named Pipe (Zero-TCP · 10 MCP Tools)</span>
              </span>
            </p>
          </div>
        </div>

        {/* Right: Metrics & Telemetry Badges */}
        <div className="flex flex-wrap items-center gap-2.5 sm:gap-3 w-full md:w-auto justify-start md:justify-end border-t md:border-t-0 pt-3 md:pt-0 border-slate-100 dark:border-slate-800/80">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200/80 dark:border-slate-700/60 text-xs">
            <Activity className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400 shrink-0" />
            <span className="text-slate-500 dark:text-slate-400">Requests:</span>
            <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{status.totalRequests}</span>
          </div>

          <div
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs ${
              status.securityAlerts > 0
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-800 dark:text-rose-300'
                : 'bg-slate-50 dark:bg-slate-800/60 border-slate-200/80 dark:border-slate-700/60 text-slate-600 dark:text-slate-300'
            }`}
          >
            {status.securityAlerts > 0 ? (
              <ShieldAlert className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400 shrink-0" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400 shrink-0" />
            )}
            <span className="text-slate-500 dark:text-slate-400">Security:</span>
            <span className="font-medium">
              {status.securityAlerts > 0 ? `${status.securityAlerts} blocked` : 'Kernel DACL + HMAC'}
            </span>
          </div>

          {lastAction && (
            <div
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200/80 dark:border-slate-700/60 text-xs max-w-xs truncate"
              title={`${lastAction.action}${lastAction.slug ? ` (${lastAction.slug})` : ''} at ${lastAction.timestamp}`}
            >
              <Radio className="w-3.5 h-3.5 text-sky-700 dark:text-sky-400 shrink-0 animate-pulse" />
              <span className="text-slate-500 dark:text-slate-400">Last Action:</span>
              <span className="font-mono font-medium text-slate-800 dark:text-slate-200 truncate">
                {lastAction.action}
                {lastAction.slug ? `(${lastAction.slug})` : ''}
              </span>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                {formatRelativeTime(lastAction.timestamp)}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Live Phase 4 Antigravity MCP Handoffs Seam (sre_agent_handoffs / sre_agent_status / sre_agent_traces) */}
      <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800/80 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-300 hover:text-[var(--color-brand-text)] cursor-pointer"
            data-testid="mcp-handoffs-toggle"
          >
            {expanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            <span>
              Antigravity MCP Handoffs (<code className="font-mono">sre_agent_handoffs</code>):{' '}
              <strong
                className={
                  openHandoffs > 0
                    ? 'text-amber-700 dark:text-amber-300'
                    : 'text-emerald-700 dark:text-emerald-400'
                }
              >
                {openHandoffs} open
              </strong>
              {handoffs.length > openHandoffs ? ` (${handoffs.length} total)` : ''}
            </span>
          </button>

          <div className="flex items-center gap-1.5">
            <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-700 dark:text-emerald-300">
              Read-Only: sre_agent_status · sre_agent_handoffs · sre_agent_traces
            </span>
          </div>
        </div>

        {expanded && (
          <div className="space-y-2" data-testid="mcp-handoffs-list">
            {handoffs.length === 0 ? (
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                No scrubbed Otto handoff packets recorded yet. Detection-Defect Bugs, Failed Worktree Upgrades, and Operator Handoffs published from Otto AI SRE appear here and over <code className="font-mono">sre_agent_handoffs</code>.
              </div>
            ) : (
              handoffs.map((pkt) => (
                <div
                  key={pkt.id}
                  data-testid={`mcp-handoff-packet-${pkt.id}`}
                  className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                      <span
                        className={`px-1.5 py-0.5 rounded border font-semibold ${
                          pkt.status === 'OPEN'
                            ? 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/30'
                            : 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                        }`}
                      >
                        {pkt.status}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                        {pkt.category}
                      </span>
                      <span className="font-semibold text-slate-800 dark:text-slate-200">{pkt.appSlug}</span>
                      <span className="text-slate-500">{formatRelativeTime(pkt.createdAt)}</span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      {pkt.traceRunId && onInspectTrace && (
                        <button
                          type="button"
                          onClick={() => onInspectTrace(pkt.traceRunId!)}
                          className="btn-ghost text-[11px] px-2 py-0.5 inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <ExternalLink className="w-3 h-3" />
                          <span>Inspect Trace</span>
                        </button>
                      )}
                      {pkt.status === 'OPEN' && (
                        <button
                          type="button"
                          disabled={resolvingId === pkt.id}
                          onClick={() => void handleResolveHandoff(pkt.id)}
                          className="btn-secondary text-[11px] px-2 py-0.5 inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          <span>{resolvingId === pkt.id ? 'Closing...' : 'Mark Resolved'}</span>
                        </button>
                      )}
                    </div>
                  </div>
                  <p className="text-xs text-slate-700 dark:text-slate-300">{pkt.summary}</p>
                  {pkt.diffPatch && (
                    <pre className="p-2 rounded-lg bg-white dark:bg-[#050b14] border border-slate-200/90 dark:border-slate-800 text-[11px] font-mono text-emerald-900 dark:text-emerald-400 overflow-x-auto max-h-28">
                      {pkt.diffPatch}
                    </pre>
                  )}
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
};
