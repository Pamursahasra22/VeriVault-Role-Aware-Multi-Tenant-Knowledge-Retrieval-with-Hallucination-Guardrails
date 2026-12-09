"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { BookOpen, Eye, Trash2, User as UserIcon, Users } from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import {
  EmptyState,
  ErrorBanner,
  SemanticStatusText,
  TableSkeleton,
} from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { chatApi, usersApi } from "@/lib/services";
import type { ConversationDetail, ConversationSummary, UserItem } from "@/types/api";

type ConversationScope = "mine" | "organization";

export default function ConversationHistoryPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
  const isOrgAdmin = Boolean(user?.is_org_admin);
  const canReadUsers = isOrgAdmin && hasPermission("user:read");

  const [scope, setScope] = useState<ConversationScope>("mine");
  const scopeInitializedRef = useRef(false);
  const [selectedUserId, setSelectedUserId] = useState<string>("");
  const [orgUsers, setOrgUsers] = useState<UserItem[]>([]);

  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [activeDetail, setActiveDetail] = useState<ConversationDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (authLoading || scopeInitializedRef.current) return;
    scopeInitializedRef.current = true;
    if (user?.is_org_admin) {
      setScope("organization");
    }
  }, [authLoading, user]);

  useEffect(() => {
    if (!canReadUsers) {
      setOrgUsers([]);
      return;
    }
    let cancelled = false;
    void usersApi
      .list()
      .then((items) => {
        if (!cancelled) setOrgUsers(items);
      })
      .catch(() => {
        if (!cancelled) setOrgUsers([]);
      });
    return () => {
      cancelled = true;
    };
  }, [canReadUsers]);

  const loadList = useCallback(async () => {
    if (authLoading) return;
    setLoading(true);
    setError(null);
    try {
      const effectiveScope: ConversationScope = isOrgAdmin ? scope : "mine";
      const effectiveUserId =
        effectiveScope === "organization" && selectedUserId ? selectedUserId : undefined;
      const res = await chatApi.listConversations(50, effectiveScope, effectiveUserId);
      setConversations(res.conversations || []);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load conversation history.");
    } finally {
      setLoading(false);
    }
  }, [authLoading, isOrgAdmin, scope, selectedUserId]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const handleScopeChange = (nextScope: ConversationScope) => {
    if (nextScope === scope) return;
    setScope(nextScope);
    setSelectedUserId("");
    setActiveDetail(null);
  };

  const openConversation = async (id: string) => {
    setDetailLoading(true);
    setError(null);
    try {
      const detail = await chatApi.getConversation(id);
      setActiveDetail(detail);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to load conversation messages.");
    } finally {
      setDetailLoading(false);
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      await chatApi.deleteConversation(id);
      if (activeDetail?.id === id) setActiveDetail(null);
      await loadList();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete conversation.");
    }
  };

  const formatOwnerLabel = (
    ownerId: string,
    fullName: string | null,
    email: string | null,
    department: string | null,
  ): string => {
    const base = fullName || email || "Organization User";
    const isSelf = Boolean(user && ownerId === user.user_id);
    const deptSuffix = department ? ` · ${department}` : "";
    return `${base}${isSelf ? " (You)" : ""}${deptSuffix}`;
  };

  const isViewingOthersThread = Boolean(
    activeDetail && user && activeDetail.user_id !== user.user_id,
  );

  return (
    <AppShell
      title="Conversation History"
      breadcrumb="Knowledge Workspace / Conversation History"
      actions={
        isOrgAdmin ? (
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="group"
              aria-label="Conversation visibility scope"
              className="inline-flex rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-0.5"
            >
              <button
                type="button"
                onClick={() => handleScopeChange("organization")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  scope === "organization"
                    ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                    : "text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                <Users className="w-3.5 h-3.5" />
                All Organization Users
              </button>
              <button
                type="button"
                onClick={() => handleScopeChange("mine")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  scope === "mine"
                    ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                    : "text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                <UserIcon className="w-3.5 h-3.5" />
                My Conversations
              </button>
            </div>
          </div>
        ) : undefined
      }
    >
      <div className="space-y-6">
        {error && <ErrorBanner message={error} onRetry={loadList} />}

        {isOrgAdmin && scope === "organization" && (
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div className="flex items-start gap-2.5 text-sm text-slate-600 dark:text-slate-300">
              <Eye className="w-4 h-4 mt-0.5 shrink-0 text-slate-500 dark:text-slate-400" />
              <div>
                <p className="font-medium text-slate-900 dark:text-slate-100">
                  Organization Oversight Mode
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Viewing threads across your organization. Opening another member&apos;s conversation is read-only and recorded in the audit log.
                </p>
              </div>
            </div>

            {orgUsers.length > 0 && (
              <div className="flex items-center gap-2.5 shrink-0">
                <label
                  htmlFor="history-user-filter"
                  className="text-xs font-medium text-slate-600 dark:text-slate-300"
                >
                  Filter by member
                </label>
                <select
                  id="history-user-filter"
                  value={selectedUserId}
                  onChange={(e) => {
                    setSelectedUserId(e.target.value);
                    setActiveDetail(null);
                  }}
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900/20 dark:focus:ring-slate-100/20"
                >
                  <option value="">All organization members</option>
                  {orgUsers.map((member) => (
                    <option key={member.id} value={member.id}>
                      {member.full_name} ({member.department})
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>
        )}

        {loading ? (
          <TableSkeleton rows={5} />
        ) : conversations.length === 0 ? (
          <EmptyState
            title="No conversations recorded yet"
            description={
              isOrgAdmin && scope === "organization"
                ? selectedUserId
                  ? "This user has not recorded any AI assistant conversations yet."
                  : "Verified Q&A threads from members of your organization will appear here."
                : "Your verified Q&A threads with source citations and faithfulness verdicts will be stored here."
            }
          />
        ) : (
          <div className="grid lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
              <div className="px-4 py-3 bg-slate-50/80 dark:bg-slate-950/60 flex items-center justify-between">
                <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  {isOrgAdmin && scope === "organization" ? "Organization Threads" : "Your Threads"}
                </span>
                <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {conversations.length}
                </span>
              </div>

              {conversations.map((conv) => {
                const isOwnConversation = Boolean(user && conv.user_id === user.user_id);
                const isSelected = activeDetail?.id === conv.id;

                return (
                  <div
                    key={conv.id}
                    onClick={() => void openConversation(conv.id)}
                    className={`p-4 cursor-pointer flex items-start justify-between gap-3 transition-colors ${
                      isSelected
                        ? "bg-slate-100 dark:bg-slate-800/80"
                        : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    }`}
                  >
                    <div className="min-w-0 space-y-1">
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {conv.title}
                      </p>
                      {isOrgAdmin && scope === "organization" && (
                        <p className="text-xs text-slate-600 dark:text-slate-300 truncate">
                          {formatOwnerLabel(
                            conv.user_id,
                            conv.user_full_name,
                            conv.user_email,
                            conv.user_department,
                          )}
                        </p>
                      )}
                      <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {conv.message_count} {conv.message_count === 1 ? "message" : "messages"} ·{" "}
                        {new Date(conv.updated_at).toLocaleDateString()}
                      </p>
                    </div>
                    {isOwnConversation && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleDelete(conv.id);
                        }}
                        className="p-1.5 rounded text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                        aria-label="Delete conversation"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
              {detailLoading ? (
                <TableSkeleton rows={3} />
              ) : !activeDetail ? (
                <div className="py-12 text-center space-y-1.5">
                  <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
                    Select a conversation thread
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Inspect verified messages, source document citations, and faithfulness scores.
                  </p>
                </div>
              ) : (
                <div className="space-y-5">
                  <div className="pb-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                        {activeDetail.title}
                      </h2>
                      <p className="text-xs text-slate-600 dark:text-slate-300">
                        Owner:{" "}
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {formatOwnerLabel(
                            activeDetail.user_id,
                            activeDetail.user_full_name,
                            activeDetail.user_email,
                            activeDetail.user_department,
                          )}
                        </span>
                        {activeDetail.user_email && activeDetail.user_full_name && (
                          <span className="text-slate-500 dark:text-slate-400">
                            {" "}
                            · {activeDetail.user_email}
                          </span>
                        )}
                      </p>
                      <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        Thread ID: {activeDetail.id}
                      </p>
                    </div>

                    {isViewingOthersThread && (
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 shrink-0">
                        <Eye className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
                        Read-only oversight
                      </span>
                    )}
                  </div>

                  <div className="space-y-4">
                    {activeDetail.messages.map((msg) => (
                      <div
                        key={msg.id}
                        className={`p-5 rounded-lg border text-sm ${
                          msg.sender === "user"
                            ? "bg-slate-50 dark:bg-slate-800/50 border-slate-200 dark:border-slate-700"
                            : "bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800"
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs mb-2.5">
                          <span className="font-medium text-slate-600 dark:text-slate-300">
                            {msg.sender === "user"
                              ? isViewingOthersThread
                                ? activeDetail.user_full_name || activeDetail.user_email || "User Query"
                                : "User Query"
                              : "Verified Assistant"}
                          </span>

                          <div className="flex items-center gap-2 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                            {msg.sender === "assistant" && (
                              <>
                                <SemanticStatusText
                                  label={msg.response_status}
                                  tone={
                                    msg.response_status.includes("verified")
                                      ? "success"
                                      : msg.response_status === "fallback"
                                        ? "warning"
                                        : "neutral"
                                  }
                                />
                                {msg.verification && (
                                  <span>
                                    · {(msg.verification.faithfulness_score * 100).toFixed(0)}% faithful
                                  </span>
                                )}
                                <span>· {msg.latency_ms} ms</span>
                              </>
                            )}
                            <span>· {new Date(msg.created_at).toLocaleTimeString()}</span>
                          </div>
                        </div>

                        <p className="text-slate-900 dark:text-slate-100 whitespace-pre-wrap leading-relaxed">
                          {msg.content}
                        </p>

                        {msg.sender === "assistant" && msg.citations && msg.citations.length > 0 && (
                          <div className="mt-4 pt-3 border-t border-slate-200/80 dark:border-slate-800 space-y-2">
                            <p className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400">
                              <BookOpen className="w-3.5 h-3.5" />
                              Citations ({msg.citations.length})
                            </p>
                            <ul className="space-y-1.5">
                              {msg.citations.map((citation) => (
                                <li
                                  key={`${msg.id}-${citation.chunk_id}`}
                                  className="text-xs text-slate-600 dark:text-slate-300 flex flex-wrap items-baseline gap-x-2"
                                >
                                  <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                                    [{citation.source_tag}]
                                  </span>
                                  <span className="font-medium text-slate-800 dark:text-slate-200">
                                    {citation.document_title}
                                  </span>
                                  {citation.page_number !== null && (
                                    <span className="font-mono text-slate-500 dark:text-slate-400">
                                      p. {citation.page_number}
                                    </span>
                                  )}
                                  <span className="text-slate-500 dark:text-slate-400">
                                    · {citation.department}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
