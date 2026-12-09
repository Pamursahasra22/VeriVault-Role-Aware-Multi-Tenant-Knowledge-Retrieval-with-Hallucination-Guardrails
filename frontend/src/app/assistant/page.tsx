"use client";

import React, { useState } from "react";
import {
  FileText,
  RotateCcw,
  Send,
} from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { ErrorBanner, SemanticStatusText } from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { chatApi } from "@/lib/services";
import type { ChatQueryResponse, CitationItem, VerificationSummary } from "@/types/api";

interface ChatTurn {
  id: string;
  sender: "user" | "assistant";
  content: string;
  response_status?: ChatQueryResponse["response_status"];
  citations?: CitationItem[];
  verification?: VerificationSummary | null;
}

const STARTER_PROMPTS = [
  "Summarize our key policy rules",
  "What are the expense approval limits?",
  "List important compliance deadlines in my documents",
];

export default function AIKnowledgeAssistantPage() {
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submitQuery = async (queryText: string) => {
    const trimmed = queryText.trim();
    if (!trimmed || sending) return;

    setError(null);
    setSending(true);
    setInput("");

    const optimisticUserId = `user-${Date.now()}`;
    setTurns((prev) => [...prev, { id: optimisticUserId, sender: "user", content: trimmed }]);

    try {
      const res = await chatApi.query({
        query: trimmed,
        conversation_id: conversationId,
      });
      setConversationId(res.conversation_id);
      const assistantTurn: ChatTurn = {
        id: res.message_id,
        sender: "assistant",
        content: res.answer,
        response_status: res.response_status,
        citations: res.citations,
        verification: res.verification,
      };
      setTurns((prev) => [...prev, assistantTurn]);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to process your question.");
    } finally {
      setSending(false);
    }
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitQuery(input);
  };

  const handleNewConversation = () => {
    setConversationId(null);
    setTurns([]);
    setError(null);
  };

  const statusMeta = (status?: ChatQueryResponse["response_status"]) => {
    if (status === "verified") {
      return { label: "Verified", tone: "success" as const };
    }
    if (status === "regenerated_verified") {
      return { label: "Verified after retry", tone: "success" as const };
    }
    if (status === "fallback") {
      return { label: "Not enough information", tone: "warning" as const };
    }
    return { label: "", tone: "neutral" as const };
  };

  return (
    <AppShell
      title="AI Assistant"
      breadcrumb="Workspace / Assistant"
      actions={
        <button
          type="button"
          onClick={handleNewConversation}
          disabled={turns.length === 0 && !conversationId}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
        >
          <RotateCcw className="w-4 h-4" />
          New chat
        </button>
      }
    >
      <div className="mx-auto w-full max-w-3xl flex flex-col h-[calc(100vh-10rem)] min-h-[500px]">
        <div className="flex-1 overflow-y-auto space-y-8 py-4">
          {turns.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center">
              <h2 className="text-2xl font-semibold text-slate-900 dark:text-slate-50">
                What would you like to know?
              </h2>
              <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
                Answers come from the documents you have access to.
              </p>
              <div className="mt-8 flex flex-wrap justify-center gap-2">
                {STARTER_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => void submitQuery(prompt)}
                    disabled={sending}
                    className="px-4 py-2 text-sm rounded-full border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            turns.map((turn) => {
              if (turn.sender === "user") {
                return (
                  <div key={turn.id} className="flex justify-end">
                    <p className="max-w-[80%] px-4 py-2.5 rounded-2xl bg-slate-100 dark:bg-slate-800 text-[15px] text-slate-900 dark:text-slate-100 whitespace-pre-wrap">
                      {turn.content}
                    </p>
                  </div>
                );
              }

              const meta = statusMeta(turn.response_status);
              const citations = turn.citations ?? [];
              const check = turn.verification;

              return (
                <div key={turn.id} className="space-y-3">
                  <p className="text-[15px] leading-7 text-slate-900 dark:text-slate-100 whitespace-pre-wrap">
                    {turn.content}
                  </p>

                  {meta.label && (
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <SemanticStatusText label={meta.label} tone={meta.tone} />
                      {check && check.total_claims > 0 && (
                        <span>
                          · {check.supported_claims} of {check.total_claims} statements supported
                        </span>
                      )}
                    </div>
                  )}

                  {citations.length > 0 && (
                    <details className="text-sm">
                      <summary className="cursor-pointer text-slate-600 dark:text-slate-300">
                        Sources ({citations.length})
                      </summary>
                      <ul className="mt-3 space-y-3">
                        {citations.map((cit) => (
                          <li
                            key={`${cit.source_tag}-${cit.chunk_id}`}
                            className="pl-3 border-l-2 border-slate-200 dark:border-slate-700"
                          >
                            <p className="flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200">
                              <FileText className="w-3.5 h-3.5 shrink-0 text-slate-400" />
                              [{cit.source_tag}] {cit.document_title}
                              {cit.page_number !== null ? `, page ${cit.page_number}` : ""}
                            </p>
                            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                              {cit.department} · {cit.confidentiality_level}
                            </p>
                            {cit.injection_risk_flagged && (
                              <p className="mt-1 text-xs font-medium text-amber-700 dark:text-amber-400">
                                Warning: this passage contains suspicious instructions
                              </p>
                            )}
                            <p className="mt-1 text-slate-600 dark:text-slate-300">
                              &ldquo;{cit.excerpt}&rdquo;
                            </p>
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                </div>
              );
            })
          )}

          {sending && (
            <p className="text-sm text-slate-500 dark:text-slate-400">Searching your documents...</p>
          )}
        </div>

        {error && (
          <div className="mb-3">
            <ErrorBanner message={error} />
          </div>
        )}

        <form onSubmit={handleSend} className="flex items-center gap-2 pt-3">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={sending}
            aria-label="Your question"
            placeholder="Ask a question..."
            className="flex-1 px-4 py-3 text-sm rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <button
            type="submit"
            disabled={sending || !input.trim()}
            className="inline-flex items-center gap-1.5 px-5 py-3 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-xl"
          >
            <Send className="w-4 h-4" />
            Send
          </button>
        </form>
      </div>
    </AppShell>
  );
}