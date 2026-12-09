"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";

import { useAuth } from "@/components/providers/AuthProvider";
import { ErrorBanner } from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";

export default function LoginPage() {
  const router = useRouter();
  const { login } = useAuth();

  const [orgSlug, setOrgSlug] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login({
        organization_slug: orgSlug.trim().toLowerCase(),
        email: email.trim(),
        password,
      });
      router.push("/assistant");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to sign in.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col justify-center px-6 py-12 bg-slate-50 dark:bg-slate-950">
      <div className="max-w-sm w-full mx-auto">
        <div className="mb-6 text-center">
          <Link
            href="/"
            className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-50"
          >
            VeriVault
          </Link>
          <h1 className="mt-3 text-2xl font-semibold text-slate-950 dark:text-slate-50">
            Sign in
          </h1>
        </div>

        <form
          onSubmit={handleSubmit}
          className="p-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-5"
        >
          {error && <ErrorBanner message={error} />}

          <div>
            <label
              htmlFor="org-slug"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Organization Slug
            </label>
            <input
              id="org-slug"
              type="text"
              required
              value={orgSlug}
              onChange={(e) => setOrgSlug(e.target.value)}
              placeholder="acme-corp"
              className="w-full px-3.5 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div>
            <label
              htmlFor="email"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Email
            </label>
            <input
              id="email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@company.com"
              className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full px-4 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 rounded-lg transition-colors"
          >
            {submitting ? "Signing in..." : "Sign In"}
          </button>

          <p className="text-center text-xs text-slate-500 dark:text-slate-400">
            New organization?{" "}
            <Link
              href="/register"
              className="font-medium text-slate-900 dark:text-blue-400 hover:underline"
            >
              Create workspace
            </Link>
          </p>
        </form>
      </div>
    </div>
  );
}
