"use client";

import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import { useTheme } from "@/components/providers/ThemeProvider";
import {
  EmptyState,
  ErrorBanner,
  KpiCell,
  TableSkeleton,
} from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { monitoringApi } from "@/lib/services";
import type { AIPerformanceAnalytics } from "@/types/api";

const WINDOW_OPTIONS = [7, 14, 30, 90] as const;

export default function AIPerformanceAnalyticsPage() {
  const { hasPermission } = useAuth();
  const { theme } = useTheme();
  const canRead = hasPermission("analytics:read");

  const [windowDays, setWindowDays] = useState<number>(14);
  const [data, setData] = useState<AIPerformanceAnalytics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAnalytics = useCallback(async () => {
    if (!canRead) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const resp = await monitoringApi.getAIPerformance(windowDays);
      setData(resp);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to load AI performance analytics.",
      );
    } finally {
      setLoading(false);
    }
  }, [canRead, windowDays]);

  useEffect(() => {
    void loadAnalytics();
  }, [loadAnalytics]);

  const axisColor = theme === "dark" ? "#94a3b8" : "#64748b";
  const gridColor = theme === "dark" ? "#1e293b" : "#e2e8f0";
  const tooltipStyle = {
    backgroundColor: theme === "dark" ? "#0f172a" : "#ffffff",
    borderColor: theme === "dark" ? "#334155" : "#e2e8f0",
    color: theme === "dark" ? "#f8fafc" : "#0f172a",
    fontSize: "12px",
    borderRadius: "8px",
  };

  const claimChartData = data
    ? [
        { category: "Supported", count: data.supported_claims_total },
        { category: "Not Supported", count: data.neutral_claims_total },
        { category: "Contradicted", count: data.contradicted_claims_total },
      ]
    : [];

  const recoveryRate =
    data && data.regeneration_triggered_count > 0
      ? Math.round((data.regeneration_recovered_count / data.regeneration_triggered_count) * 100)
      : null;

  return (
    <AppShell
      title="AI Performance Analytics"
      breadcrumb="Governance / AI Performance"
      actions={
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 p-0.5">
            {WINDOW_OPTIONS.map((days) => (
              <button
                key={days}
                type="button"
                onClick={() => setWindowDays(days)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors font-mono tabular-nums ${
                  windowDays === days
                    ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                }`}
              >
                {days}d
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => void loadAnalytics()}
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
          title="Analytics access restricted"
          description="Your assigned roles do not include the analytics:read permission required to view NLI verification telemetry."
        />
      ) : error ? (
        <ErrorBanner message={error} onRetry={() => void loadAnalytics()} />
      ) : loading || !data ? (
        <TableSkeleton rows={6} />
      ) : (
        <div className="space-y-6">
          <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <KpiCell
              label="Avg Faithfulness Score"
              value={`${(data.average_faithfulness_score * 100).toFixed(1)}%`}
              subtext={`${data.total_verified_responses} verified responses`}
              tone={
                data.average_faithfulness_score >= 0.85
                  ? "success"
                  : data.average_faithfulness_score >= 0.7
                    ? "warning"
                    : "neutral"
              }
            />
            <KpiCell
              label="Atomic Claims Evaluated"
              value={data.total_claims_evaluated}
              subtext={`${data.supported_claims_total} supported · ${data.contradicted_claims_total} contradicted`}
            />
            <KpiCell
              label="Regeneration Recovery"
              value={recoveryRate === null ? "N/A" : `${recoveryRate}%`}
              subtext={`${data.regeneration_recovered_count}/${data.regeneration_triggered_count} recovered · ${data.rejection_count} fallbacks`}
              tone={recoveryRate !== null && recoveryRate >= 50 ? "success" : "neutral"}
            />
            <KpiCell
              label="P50 / P95 Latency"
              value={`${Math.round(data.p50_response_latency_ms)} / ${Math.round(data.p95_response_latency_ms)} ms`}
              subtext={`Retrieval ${Math.round(data.avg_retrieval_latency_ms)}ms · NLI ${Math.round(data.avg_verification_latency_ms)}ms`}
            />
          </section>

          <section className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  DeBERTa-v3 Claim Verdict Distribution
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Atomic claim verification outcomes across the selected {windowDays}-day window
                </p>
              </div>
              {data.total_claims_evaluated === 0 ? (
                <p className="py-16 text-center text-xs text-slate-500 dark:text-slate-400">
                  No verified claims recorded in this window yet.
                </p>
              ) : (
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={claimChartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                      <XAxis dataKey="category" stroke={axisColor} fontSize={12} />
                      <YAxis stroke={axisColor} fontSize={12} allowDecimals={false} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Bar dataKey="count" name="Claims" fill="#2563eb" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Daily Response &amp; Stage Latency (ms)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Average end-to-end, P95, vector retrieval, and NLI verification latency
                </p>
              </div>
              {data.daily_trend.length === 0 ? (
                <p className="py-16 text-center text-xs text-slate-500 dark:text-slate-400">
                  No latency trend samples recorded in this window yet.
                </p>
              ) : (
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={data.daily_trend}>
                      <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                      <XAxis dataKey="date" stroke={axisColor} fontSize={11} />
                      <YAxis stroke={axisColor} fontSize={11} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Line
                        type="monotone"
                        dataKey="avg_response_ms"
                        name="Avg Total (ms)"
                        stroke="#2563eb"
                        strokeWidth={2}
                        dot={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="p95_response_ms"
                        name="P95 Total (ms)"
                        stroke="#0f172a"
                        strokeWidth={1.5}
                        strokeDasharray="4 4"
                        dot={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="avg_verification_ms"
                        name="Avg NLI (ms)"
                        stroke="#059669"
                        strokeWidth={2}
                        dot={false}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </section>

          <section className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            <div className="mb-4">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Daily Faithfulness Trend
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Mean faithfulness score (0.00–1.00) computed from persisted claim verification logs
              </p>
            </div>
            {data.daily_trend.length === 0 ? (
              <p className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                Submit queries in the AI Assistant to populate daily faithfulness metrics.
              </p>
            ) : (
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={data.daily_trend}>
                    <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                    <XAxis dataKey="date" stroke={axisColor} fontSize={11} />
                    <YAxis stroke={axisColor} fontSize={11} domain={[0, 1]} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Line
                      type="monotone"
                      dataKey="avg_faithfulness_score"
                      name="Faithfulness Score"
                      stroke="#059669"
                      strokeWidth={2}
                      dot={{ r: 3 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </section>
        </div>
      )}
    </AppShell>
  );
}
