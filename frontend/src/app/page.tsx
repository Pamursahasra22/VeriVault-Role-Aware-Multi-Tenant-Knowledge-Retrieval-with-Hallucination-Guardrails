import Link from "next/link";
import { ArrowRight } from "lucide-react";

const FEATURES = [
  {
    title: "Role-Based Access",
    summary: "Users only see documents approved for their department and role.",
  },
  {
    title: "Verified Answers",
    summary: "Every response cites authorized files and checks claims before display.",
  },
  {
    title: "Full Oversight",
    summary: "Organization heads monitor usage, conversations, and security logs.",
  },
];

export default function LandingPage() {
  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      <header className="bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800">
        <div className="max-w-5xl mx-auto h-16 px-6 flex items-center justify-between gap-8">
          <Link
            href="/"
            className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0"
          >
            VeriVault
          </Link>

         

          <Link
            href="/login"
            className="px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Sign In
          </Link>
        </div>
      </header>

      <main className="flex-1 flex flex-col justify-center max-w-5xl w-full mx-auto px-6 py-20">
        <div className="max-w-2xl">
          <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-slate-950 dark:text-slate-50 leading-tight">
          Right Answers ,Right People!!
          </h1>
          <p className="mt-4 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
           Search your organization's documents and get source-backed answers, limited to what your role allows.
          </p>

          <div className="mt-8 flex flex-wrap items-center gap-3">
            <Link
              href="/register"
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap"
            >
              Create Workspace
              <ArrowRight className="w-4 h-4" />
            </Link>
            <Link
              href="/login"
              className="inline-flex items-center px-5 py-2.5 text-sm font-medium text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap"
            >
              Sign In
            </Link>
          </div>
        </div>

        <div className="mt-16 pt-10 border-t border-slate-200 dark:border-slate-800 grid sm:grid-cols-3 gap-8">
          {FEATURES.map((item) => (
            <div key={item.title}>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {item.title}
              </h2>
              <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                {item.summary}
              </p>
            </div>
          ))}
        </div>
      </main>

      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="max-w-5xl mx-auto px-6 py-5 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span>"Enterprise multi-tenant AI knowledge management with PostgreSQL Row-Level Security, 5-agent LangGraph orchestration, and DeBERTa-v3 NLI hallucination verification"</span>
          
        </div>
      </footer>
    </div>
  );
}
