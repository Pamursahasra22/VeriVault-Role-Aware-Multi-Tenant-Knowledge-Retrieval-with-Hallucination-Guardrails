"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";

import { useAuth } from "@/components/providers/AuthProvider";
import { ErrorBanner } from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";

export default function RegisterOrganizationPage() {
  const router = useRouter();
  const { registerOrganization } = useAuth();

  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [adminName, setAdminName] = useState("");
  const [adminEmail, setAdminEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleOrgNameChange = (value: string) => {
    setOrgName(value);
    const derived = value
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 60);
    setOrgSlug(derived);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await registerOrganization({
        organization_name: orgName.trim(),
        organization_slug: orgSlug.trim().toLowerCase(),
        admin_full_name: adminName.trim(),
        admin_email: adminEmail.trim(),
        admin_password: password,
      });
      router.push("/organization");
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Organization registration failed. Please check all fields and try again.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-[#F7F8FA] dark:bg-[#090E1A]">
      {/* Left Institutional Panel */}
      <div className="hidden lg:flex lg:col-span-5 flex-col justify-between p-12 xl:p-16 bg-slate-900 text-slate-100 border-r border-slate-800">
        <div>
          <Link href="/" className="font-display text-lg font-bold tracking-tight text-white">
             VeriVault
          </Link>
          <p className="mt-12 text-xs font-medium text-blue-400">
            New Tenant Provisioning
          </p>
          <h1 className="mt-3 text-3xl font-bold text-white leading-snug">
            Launch an Isolated Enterprise Knowledge Workspace
          </h1>
          <p className="mt-5 text-sm text-slate-300 leading-relaxed max-w-md">
            Registering an organization provisions dedicated PostgreSQL RLS boundaries, seeds 6
            default enterprise roles, and configures strict hallucination guardrails.
          </p>
        </div>

        <div className="pt-8 border-t border-slate-800 space-y-4 text-sm text-slate-300">
          <div>
            <p className="font-medium text-white">Pre-Configured Enterprise RBAC</p>
            <p className="mt-0.5 text-xs text-slate-400">
              Includes Super Admin, Org Admin, HR, Finance, Engineering, and General Employee roles.
            </p>
          </div>
          <div>
            <p className="font-medium text-white">100% On-Premise AI Stack</p>
            <p className="mt-0.5 text-xs text-slate-400">
              Documents remain within your infrastructure across BGE embeddings, Ollama, and DeBERTa-v3.
            </p>
          </div>
        </div>
      </div>

      {/* Right Form Canvas */}
      <div className="lg:col-span-7 flex flex-col justify-center px-6 sm:px-12 py-12">
        <div className="max-w-lg w-full mx-auto">
          <div className="mb-8">
            <Link
              href="/"
              className="lg:hidden inline-block font-display text-lg font-bold text-slate-900 dark:text-slate-50 mb-6"
            >
              VeriVault
            </Link>
            <h2 className="text-2xl font-bold text-slate-950 dark:text-slate-50">
              Register an Organization
            </h2>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Create your tenant identifier and primary administrator account.
            </p>
          </div>

          <form
            onSubmit={handleSubmit}
            className="p-8 sm:p-10 rounded-xl border border-slate-200/90 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-5"
          >
            {error && <ErrorBanner message={error} />}

            <div className="grid sm:grid-cols-2 gap-5">
              <div>
                <label
                  htmlFor="org-name"
                  className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-2"
                >
                  Organization Name
                </label>
                <input
                  id="org-name"
                  type="text"
                  required
                  minLength={2}
                  value={orgName}
                  onChange={(e) => handleOrgNameChange(e.target.value)}
                  placeholder="Acme Global Corp"
                  className="w-full px-4 py-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>

              <div>
                <label
                  htmlFor="org-slug"
                  className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-2"
                >
                  Tenant Slug
                </label>
                <input
                  id="org-slug"
                  type="text"
                  required
                  minLength={3}
                  value={orgSlug}
                  onChange={(e) => setOrgSlug(e.target.value)}
                  placeholder="acme-global-corp"
                  className="w-full px-4 py-3 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="admin-name"
                className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-2"
              >
                Administrator Full Name
              </label>
              <input
                id="admin-name"
                type="text"
                required
                minLength={2}
                value={adminName}
                onChange={(e) => setAdminName(e.target.value)}
                placeholder="Priya Sharma"
                className="w-full px-4 py-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="admin-email"
                className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-2"
              >
                Administrator Email
              </label>
              <input
                id="admin-email"
                type="email"
                required
                value={adminEmail}
                onChange={(e) => setAdminEmail(e.target.value)}
                placeholder="admin@acme.com"
                className="w-full px-4 py-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="admin-password"
                className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-2"
              >
                Administrator Password
              </label>
              <input
                id="admin-password"
                type="password"
                required
                minLength={12}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 12 characters"
                className="w-full px-4 py-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                Must include at least 12 characters with uppercase, lowercase, number, and symbol.
              </p>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full px-5 py-3 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 rounded-lg transition-colors"
            >
              {submitting ? "Provisioning Organization..." : "Create Organization Workspace"}
            </button>

            <p className="pt-2 text-center text-sm text-slate-600 dark:text-slate-400">
              Already registered?{" "}
              <Link
                href="/login"
                className="font-medium text-slate-950 dark:text-blue-400 hover:underline"
              >
                Sign in to workspace
              </Link>
            </p>
          </form>
        </div>
      </div>
    </div>
  );
}
