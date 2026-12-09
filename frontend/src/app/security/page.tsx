"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, RefreshCw, ShieldAlert } from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import {
  EmptyState,
  ErrorBanner,
  KpiCell,
  SemanticStatusText,
  TableSkeleton,
} from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { monitoringApi } from "@/lib/services";
import type { SecurityEventItem } from "@/types/api";

const SEVERITY_OPTIONS = ["", "critical", "high", "medium", "low"] as const;
const EVENT_TYPE_OPTIONS = [
  "",
  "prompt_injection_query_blocked",
  "unauthorized_document_access",
  "coordinated_prompt_injection_attack",
  "suspicious_access_burst",
  "unauthorized_data_reconnaissance",
  "hallucination_spike_alert",
  "failed_login_attempt",
  "cross_tenant_probe",
] as const;

const PAGE_SIZE = 25;

function severityTone(
  severity: SecurityEventItem["severity"],
): "danger" | "warning" | "neutral" {
  if (severity === "critical" || severity === "high") return "danger";
  if (severity === "medium") return "warning";
  return "neutral";
}

export default function SecurityMonitoringPage() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("security:read");

  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severityCounts, setSeverityCounts] = useState<Record<string, number>>({});
  const [severityFilter, setSeverityFilter] = useState("");
  const [eventTypeFilter, setEventTypeFilter] = useState("");
  const [offset, setOffset] = useState(0);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    if (!canRead) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await monitoringApi.listSecurityEvents({
        limit: PAGE_SIZE,
        offset,
        severity: severityFilter || undefined,
        event_type: eventTypeFilter || undefined,
      });
      setEvents(data.items);
      setTotal(data.total);
      setSeverityCounts(data.severity_counts ?? {});
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load security events.");
    } finally {
      setLoading(false);
    }
  }, [canRead, offset, severityFilter, eventTypeFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const handleSeverityChange = (value: string) => {
    setSeverityFilter(value);
    setOffset(0);
  };

  const handleEventTypeChange = (value: string) => {
    setEventTypeFilter(value);
    setOffset(0);
  };

  return (
    <AppShell
      title="Security Monitoring"
      breadcrumb="Governance / Security Monitoring"
      actions={
        <button
          type="button"
          onClick={() => void loadEvents()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      }
    >
      {!canRead ? (
        <EmptyState
          title="Security telemetry restricted"
          description="Your assigned roles do not include the security:read permission required to inspect organization security events."
        />
      ) : (
        <div className="space-y-6">
          <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <KpiCell
              label="Critical Events"
              value={severityCounts.critical ?? 0}
              subtext="Immediate triage required"
              tone={(severityCounts.critical ?? 0) > 0 ? "danger" : "neutral"}
            />
            <KpiCell
              label="High Severity"
              value={severityCounts.high ?? 0}
              subtext="Blocked probes & spikes"
              tone={(severityCounts.high ?? 0) > 0 ? "danger" : "neutral"}
            />
            <KpiCell
              label="Medium Severity"
              value={severityCounts.medium ?? 0}
              subtext="Policy or auth warnings"
              tone={(severityCounts.medium ?? 0) > 0 ? "warning" : "neutral"}
            />
            <KpiCell
              label="Low Severity"
              value={severityCounts.low ?? 0}
              subtext="Informational telemetry"
              tone="neutral"
            />
          </section>

          <section className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-end gap-4">
            <div className="min-w-[180px]">
              <label
                htmlFor="severity-filter"
                className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5"
              >
                Severity
              </label>
              <select
                id="severity-filter"
                value={severityFilter}
                onChange={(e) => handleSeverityChange(e.target.value)}
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm text-slate-900 dark:text-slate-100"
              >
                {SEVERITY_OPTIONS.map((opt) => (
                  <option key={opt || "all"} value={opt}>
                    {opt ? opt.charAt(0).toUpperCase() + opt.slice(1) : "All severities"}
                  </option>
                ))}
              </select>
            </div>

            <div className="min-w-[260px]">
              <label
                htmlFor="event-type-filter"
                className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5"
              >
                Event Type
              </label>
              <select
                id="event-type-filter"
                value={eventTypeFilter}
                onChange={(e) => handleEventTypeChange(e.target.value)}
                className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm text-slate-900 dark:text-slate-100"
              >
                {EVENT_TYPE_OPTIONS.map((opt) => (
                  <option key={opt || "all"} value={opt}>
                    {opt ? opt.replaceAll("_", " ") : "All event types"}
                  </option>
                ))}
              </select>
            </div>

            <div className="ml-auto text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              {total} total records
            </div>
          </section>

          {error && <ErrorBanner message={error} onRetry={() => void loadEvents()} />}

          {loading ? (
            <TableSkeleton rows={6} />
          ) : events.length === 0 ? (
            <EmptyState
              title="No matching security events"
              description="Prompt-injection blocks, unauthorized access attempts, and Agent 5 behavioral anomaly alerts will appear here when recorded."
            />
          ) : (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-900/60">
                      <th className="py-3 px-4 w-8" aria-label="Expand details" />
                      <th className="py-3 px-4">Timestamp</th>
                      <th className="py-3 px-4">Severity</th>
                      <th className="py-3 px-4">Event Type</th>
                      <th className="py-3 px-4">Actor &amp; Source</th>
                      <th className="py-3 px-4">Description</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                    {events.map((ev) => {
                      const isExpanded = expandedId === ev.id;
                      return (
                        <React.Fragment key={ev.id}>
                          <tr
                            className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                            onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                          >
                            <td className="py-3 px-4 text-slate-400">
                              {isExpanded ? (
                                <ChevronDown className="w-4 h-4" />
                              ) : (
                                <ChevronRight className="w-4 h-4" />
                              )}
                            </td>
                            <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap tabular-nums">
                              {new Date(ev.created_at).toLocaleString()}
                            </td>
                            <td className="py-3 px-4 whitespace-nowrap">
                              <SemanticStatusText
                                label={ev.severity.toUpperCase()}
                                tone={severityTone(ev.severity)}
                              />
                            </td>
                            <td className="py-3 px-4 font-mono text-xs text-slate-800 dark:text-slate-200 whitespace-nowrap">
                              {ev.event_type}
                            </td>
                            <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              <span>{ev.user_email ?? "Unauthenticated"}</span>
                              {ev.ip_address && (
                                <span className="font-mono"> · {ev.ip_address}</span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-slate-700 dark:text-slate-300 max-w-md truncate">
                              {ev.description}
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-slate-50/70 dark:bg-slate-950/60">
                              <td colSpan={6} className="p-4">
                                <div className="space-y-2">
                                  <div className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300">
                                    <ShieldAlert className="w-3.5 h-3.5 text-slate-500" />
                                    Event Metadata (Read-Only)
                                  </div>
                                  <p className="text-xs text-slate-700 dark:text-slate-300">
                                    {ev.description}
                                  </p>
                                  <pre className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-mono text-slate-700 dark:text-slate-300 overflow-x-auto">
                                    {JSON.stringify(ev.metadata ?? {}, null, 2)}
                                  </pre>
                                </div>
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
                  Showing {offset + 1}–{Math.min(offset + events.length, total)} of {total}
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
