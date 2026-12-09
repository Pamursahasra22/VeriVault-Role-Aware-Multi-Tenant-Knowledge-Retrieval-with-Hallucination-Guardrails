"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, Lock, RefreshCw } from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import {
  EmptyState,
  ErrorBanner,
  SemanticStatusText,
  TableSkeleton,
} from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { monitoringApi } from "@/lib/services";
import type { AuditLogItem } from "@/types/api";

const PAGE_SIZE = 30;

function statusTone(status: AuditLogItem["status"]): "success" | "warning" | "danger" {
  if (status === "success") return "success";
  if (status === "denied") return "warning";
  return "danger";
}

export default function AuditLogsPage() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("audit:read");

  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [actionFilter, setActionFilter] = useState("");
  const [appliedAction, setAppliedAction] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [offset, setOffset] = useState(0);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    if (!canRead) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await monitoringApi.listAuditLogs({
        limit: PAGE_SIZE,
        offset,
        action: appliedAction.trim() || undefined,
        status: statusFilter || undefined,
      });
      setLogs(data.items);
      setTotal(data.total);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load audit logs.");
    } finally {
      setLoading(false);
    }
  }, [canRead, offset, appliedAction, statusFilter]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const handleFilterSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setOffset(0);
    setAppliedAction(actionFilter);
  };

  return (
    <AppShell
      title="Audit Logs"
      breadcrumb="Governance / Audit Logs"
      actions={
        <div className="flex items-center gap-3">
          <span className="hidden sm:inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
            <Lock className="w-3.5 h-3.5" />
            Append-only read view
          </span>
          <button
            type="button"
            onClick={() => void loadLogs()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      }
    >
      {!canRead ? (
        <EmptyState
          title="Audit log access restricted"
          description="Your assigned roles do not include the audit:read permission required to inspect organization audit trails."
        />
      ) : (
        <div className="space-y-6">
          <form
            onSubmit={handleFilterSubmit}
            className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-end gap-4"
          >
            <div className="min-w-[240px] flex-1 max-w-sm">
              <label
                htmlFor="action-filter"
                className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5"
              >
                Action Name
              </label>
              <input
                id="action-filter"
                type="text"
                value={actionFilter}
                onChange={(e) => setActionFilter(e.target.value)}
                placeholder="e.g. document.upload, auth.login, chat.query"
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
              />
            </div>

            <div className="min-w-[160px]">
              <label
                htmlFor="status-filter"
                className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5"
              >
                Outcome
              </label>
              <select
                id="status-filter"
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setOffset(0);
                }}
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm text-slate-900 dark:text-slate-100"
              >
                <option value="">All outcomes</option>
                <option value="success">Success</option>
                <option value="denied">Denied</option>
                <option value="failure">Failure</option>
              </select>
            </div>

            <button
              type="submit"
              className="h-9 px-4 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 text-xs font-medium hover:bg-slate-800 dark:hover:bg-slate-200 transition-colors"
            >
              Apply Filter
            </button>

            {(appliedAction || statusFilter) && (
              <button
                type="button"
                onClick={() => {
                  setActionFilter("");
                  setAppliedAction("");
                  setStatusFilter("");
                  setOffset(0);
                }}
                className="h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                Reset
              </button>
            )}

            <div className="ml-auto text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              {total} audit records
            </div>
          </form>

          {error && <ErrorBanner message={error} onRetry={() => void loadLogs()} />}

          {loading ? (
            <TableSkeleton rows={8} />
          ) : logs.length === 0 ? (
            <EmptyState
              title="No audit log entries found"
              description="Authentication events, RBAC changes, document uploads, and AI queries are recorded automatically in PostgreSQL."
            />
          ) : (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-900/60">
                      <th className="py-3 px-4 w-8" aria-label="Expand payload" />
                      <th className="py-3 px-4">Timestamp</th>
                      <th className="py-3 px-4">Action</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4">Actor</th>
                      <th className="py-3 px-4">Resource</th>
                      <th className="py-3 px-4">IP Address</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                    {logs.map((entry) => {
                      const isExpanded = expandedId === entry.id;
                      return (
                        <React.Fragment key={entry.id}>
                          <tr
                            onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                            className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                          >
                            <td className="py-3 px-4 text-slate-400">
                              {isExpanded ? (
                                <ChevronDown className="w-4 h-4" />
                              ) : (
                                <ChevronRight className="w-4 h-4" />
                              )}
                            </td>
                            <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap tabular-nums">
                              {new Date(entry.created_at).toLocaleString()}
                            </td>
                            <td className="py-3 px-4 font-mono text-xs text-slate-900 dark:text-slate-100 whitespace-nowrap">
                              {entry.action}
                            </td>
                            <td className="py-3 px-4 whitespace-nowrap">
                              <SemanticStatusText
                                label={entry.status.toUpperCase()}
                                tone={statusTone(entry.status)}
                              />
                            </td>
                            <td className="py-3 px-4 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                              {entry.user_email ?? "System"}
                            </td>
                            <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              <span>{entry.resource_type}</span>
                              {entry.resource_id && (
                                <span className="font-mono">
                                  {" "}
                                  · {entry.resource_id.slice(0, 8)}
                                </span>
                              )}
                            </td>
                            <td className="py-3 px-4 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                              {entry.ip_address ?? "—"}
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-slate-50/70 dark:bg-slate-950/60">
                              <td colSpan={7} className="p-4 space-y-2">
                                <div className="text-xs text-slate-500 dark:text-slate-400">
                                  Record ID: <span className="font-mono">{entry.id}</span>
                                  {entry.user_agent ? ` · Agent: ${entry.user_agent}` : ""}
                                </div>
                                <pre className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-mono text-slate-700 dark:text-slate-300 overflow-x-auto">
                                  {JSON.stringify(entry.details ?? {}, null, 2)}
                                </pre>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span className="font-mono tabular-nums">
                  Showing {offset + 1}–{Math.min(offset + logs.length, total)} of {total}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                    className="px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={offset + PAGE_SIZE >= total}
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                    className="px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </AppShell>
  );
}
