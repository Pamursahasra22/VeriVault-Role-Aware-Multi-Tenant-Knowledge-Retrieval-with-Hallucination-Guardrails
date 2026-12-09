"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import { EmptyState, ErrorBanner, KpiCell, TableSkeleton } from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { monitoringApi } from "@/lib/services";
import type { AnalyticsOverview } from "@/types/api";

const VERDICT_COLORS: Record<string, string> = {
  passed: "#16A34A",
  regenerated_passed: "#2563EB",
  rejected: "#DC2626",
  fallback: "#D97706",
  skipped: "#64748B",
};

export default function AdminDashboardPage() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("analytics:read");

  const [windowDays, setWindowDays] = useState(14);
  const [data, setData] = useState<AnalyticsOverview | null>(null);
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
      const res = await monitoringApi.getAnalyticsOverview(windowDays);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load dashboard.");
    } finally {
      setLoading(false);
    }
  }, [canRead, windowDays]);

  useEffect(() => {
    void loadAnalytics();
  }, [loadAnalytics]);

  const windowSelector = (
    <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
      {[7, 14, 30].map((days) => (
        <button
          key={days}
          type="button"
          onClick={() => setWindowDays(days)}
          className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap font-mono tabular-nums ${
            windowDays === days
              ? "bg-white dark:bg-slate-900 text-slate-950 dark:text-slate-50 shadow-sm"
              : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
          }`}
        >
          {days}d
        </button>
      ))}
    </div>
  );

  return (
    <AppShell title="Dashboard" actions={windowSelector}>
      {!canRead ? (
        <EmptyState title="Access restricted" description="Analytics permission required." />
      ) : loading ? (
        <TableSkeleton rows={6} />
      ) : error ? (
        <ErrorBanner message={error} onRetry={loadAnalytics} />
      ) : !data ? (
        <EmptyState title="No data yet" description="Metrics appear once users ask questions." />
      ) : (
        <div className="space-y-8">
          <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <KpiCell label="Users" value={data.kpis.total_registered_users} />
            <KpiCell label="Documents" value={data.kpis.total_uploaded_documents} />
            <KpiCell label="Questions" value={data.kpis.total_questions_asked} />
            <KpiCell
              label="Faithfulness"
              value={`${(data.kpis.average_faithfulness_score * 100).toFixed(1)}%`}
              tone="success"
            />
            <KpiCell
              label="Retrievals"
              value={data.kpis.successful_retrieval_requests}
              tone="success"
            />
            <KpiCell
              label="Blocked Attempts"
              value={data.kpis.unauthorized_access_attempts}
              tone={data.kpis.unauthorized_access_attempts > 0 ? "danger" : "neutral"}
            />
            <KpiCell
              label="Avg Latency"
              value={`${Math.round(data.kpis.average_response_time_ms)} ms`}
            />
            <KpiCell
              label="P95 Latency"
              value={`${Math.round(data.kpis.p95_response_latency_ms)} ms`}
            />
          </section>

          <section className="grid lg:grid-cols-2 gap-6">
            <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Daily Queries
              </h2>
              <div className="h-64 mt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.daily_ai_queries}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#94A3B8" strokeOpacity={0.2} />
                    <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Area
                      type="monotone"
                      dataKey="total_queries"
                      name="Total"
                      stroke="#2563EB"
                      fill="#2563EB"
                      fillOpacity={0.14}
                    />
                    <Area
                      type="monotone"
                      dataKey="verified_queries"
                      name="Verified"
                      stroke="#16A34A"
                      fill="#16A34A"
                      fillOpacity={0.14}
                    />
                    <Area
                      type="monotone"
                      dataKey="fallback_queries"
                      name="Fallback"
                      stroke="#D97706"
                      fill="#D97706"
                      fillOpacity={0.12}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Department Usage
              </h2>
              <div className="h-64 mt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.department_wise_usage}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#94A3B8" strokeOpacity={0.2} />
                    <XAxis dataKey="department" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="documents_count" name="Documents" fill="#1E3A5F" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="queries_count" name="Queries" fill="#2563EB" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Verification Outcomes
              </h2>
              <div className="h-64 mt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={data.verification_outcomes}
                      dataKey="count"
                      nameKey="verdict"
                      cx="50%"
                      cy="50%"
                      innerRadius={54}
                      outerRadius={88}
                      paddingAngle={2}
                    >
                      {data.verification_outcomes.map((entry) => (
                        <Cell
                          key={entry.verdict}
                          fill={VERDICT_COLORS[entry.verdict] || "#64748B"}
                        />
                      ))}
                    </Pie>
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Security Events
              </h2>
              <div className="h-64 mt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.security_events} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#94A3B8" strokeOpacity={0.2} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                    <YAxis type="category" dataKey="event_type" width={150} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" name="Events" fill="#DC2626" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Retrieval Activity
              </h2>
              <div className="h-64 mt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.retrieval_activity}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#94A3B8" strokeOpacity={0.2} />
                    <XAxis dataKey="permission_decision" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="count" name="Requests" fill="#2563EB" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="avg_latency_ms" name="Avg Latency (ms)" fill="#64748B" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Response Latency
              </h2>
              <div className="h-64 mt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={data.system_performance}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#94A3B8" strokeOpacity={0.2} />
                    <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                    <YAxis tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Line
                      type="monotone"
                      dataKey="avg_response_ms"
                      name="Avg (ms)"
                      stroke="#2563EB"
                      strokeWidth={2}
                      dot={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="p95_response_ms"
                      name="P95 (ms)"
                      stroke="#DC2626"
                      strokeWidth={2}
                      dot={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          </section>
        </div>
      )}
    </AppShell>
  );
}
