"use client";

import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";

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
import type { AIPerformanceAnalytics } from "@/types/api";

const WINDOW_OPTIONS = [7, 14, 30, 90] as const;

function formatPercent(part: number, total: number): string {
  if (total <= 0) return "0.0%";
  return `${((part / total) * 100).toFixed(1)}%`;
}

function getFaithfulnessRating(score: number): {
  label: string;
  tone: "success" | "warning" | "danger" | "neutral";
} {
  if (score >= 0.85) return { label: "High Grounding", tone: "success" };
  if (score >= 0.7) return { label: "Moderate Grounding", tone: "warning" };
  if (score > 0) return { label: "Needs Review", tone: "danger" };
  return { label: "No Verified Data", tone: "neutral" };
}

export default function AIPerformanceAnalyticsPage() {
  const { hasPermission } = useAuth();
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
      setError(err instanceof ApiClientError ? err.message : "Failed to load analytics.");
    } finally {
      setLoading(false);
    }
  }, [canRead, windowDays]);

  useEffect(() => {
    void loadAnalytics();
  }, [loadAnalytics]);

  const recoveryRate =
    data && data.regeneration_triggered_count > 0
      ? Math.round((data.regeneration_recovered_count / data.regeneration_triggered_count) * 100)
      : null;

  const faithfulnessRating = data
    ? getFaithfulnessRating(data.average_faithfulness_score)
    : { label: "No Verified Data", tone: "neutral" as const };

  const orderedDailyRecords = data ? [...data.daily_trend].reverse() : [];

  return (
    <AppShell
      title="Analytics"
      actions={
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 p-0.5">
            {WINDOW_OPTIONS.map((days) => (
              <button
                key={days}
                type="button"
                onClick={() => setWindowDays(days)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors font-mono tabular-nums whitespace-nowrap ${
                  windowDays === days
                    ? "bg-white dark:bg-slate-900 text-slate-950 dark:text-slate-50 shadow-sm"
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
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      }
    >
      {!canRead ? (
        <EmptyState title="Access restricted" description="Analytics read permission required." />
      ) : error ? (
        <ErrorBanner message={error} onRetry={() => void loadAnalytics()} />
      ) : loading || !data ? (
        <TableSkeleton rows={6} />
      ) : (
        <div className="space-y-6">
          {/* 1. Written Executive Summary */}
          <section className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/80 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Executive Performance Summary ({data.window_days}-Day Period)
              </h2>
              <SemanticStatusText
                label={faithfulnessRating.label}
                tone={faithfulnessRating.tone}
              />
            </div>

            {data.total_verified_responses === 0 && data.total_claims_evaluated === 0 ? (
              <p className="text-sm text-slate-600 dark:text-slate-300 leading-7">
                No verified assistant responses have been recorded during the last{" "}
                <span className="font-mono tabular-nums font-medium">{data.window_days}</span> days.
                Once team members begin querying organization documents, a complete written summary
                of faithfulness, claim verification, and response speed will appear here.
              </p>
            ) : (
              <div className="space-y-3 text-sm text-slate-700 dark:text-slate-300 leading-7">
                <p>
                  Over the past{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.window_days}
                  </span>{" "}
                  days, the platform completed{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.total_verified_responses}
                  </span>{" "}
                  verified responses and evaluated{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.total_claims_evaluated}
                  </span>{" "}
                  individual factual claims, achieving an average faithfulness score of{" "}
                  <span className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                    {(data.average_faithfulness_score * 100).toFixed(1)}%
                  </span>
                  .
                </p>
                <p>
                  Of all evaluated claims,{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.supported_claims_total}
                  </span>{" "}
                  ({formatPercent(data.supported_claims_total, data.total_claims_evaluated)}) were
                  directly supported by authorized source documents,{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.neutral_claims_total}
                  </span>{" "}
                  ({formatPercent(data.neutral_claims_total, data.total_claims_evaluated)}) were
                  marked not supported, and{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.contradicted_claims_total}
                  </span>{" "}
                  ({formatPercent(data.contradicted_claims_total, data.total_claims_evaluated)}) were
                  flagged as contradicted.
                </p>
                <p>
                  Automatic answer regeneration was triggered{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.regeneration_triggered_count}
                  </span>{" "}
                  time{data.regeneration_triggered_count === 1 ? "" : "s"}
                  {recoveryRate !== null ? (
                    <>
                      , successfully recovering{" "}
                      <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                        {data.regeneration_recovered_count}
                      </span>{" "}
                      response{data.regeneration_recovered_count === 1 ? "" : "s"} (
                      <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                        {recoveryRate}%
                      </span>{" "}
                      recovery rate)
                    </>
                  ) : null}
                  , with{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {data.rejection_count}
                  </span>{" "}
                  response{data.rejection_count === 1 ? "" : "s"} rejected for insufficient
                  evidence. Typical end-to-end latency was{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {Math.round(data.p50_response_latency_ms)} ms
                  </span>{" "}
                  at the median (P50) and{" "}
                  <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                    {Math.round(data.p95_response_latency_ms)} ms
                  </span>{" "}
                  at the 95th percentile (P95).
                </p>
              </div>
            )}
          </section>

          
        </div>
      )}
    </AppShell>
  );
}
