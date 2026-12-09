"use client";

import React, { useState } from "react";
import { LogOut, Moon, Sun } from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import { useTheme } from "@/components/providers/ThemeProvider";

export default function SettingsPage() {
  const { user, logout, logoutAllDevices } = useAuth();
  const { theme, setTheme } = useTheme();
  const [busyAction, setBusyAction] = useState<"logout" | "logout_all" | null>(null);

  if (!user) return null;

  const handleLogout = async () => {
    setBusyAction("logout");
    await logout();
  };

  const handleLogoutAll = async () => {
    setBusyAction("logout_all");
    await logoutAllDevices();
  };

  return (
    <AppShell title="Settings">
      <div className="max-w-2xl space-y-6">
        <section className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Account</h2>
          <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Name</dt>
              <dd className="mt-1 font-medium text-slate-900 dark:text-slate-100">
                {user.full_name}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Email</dt>
              <dd className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200">
                {user.email}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Organization</dt>
              <dd className="mt-1 font-mono text-xs text-slate-900 dark:text-slate-100">
                {user.organization_slug || user.organization_id.slice(0, 8)}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Role</dt>
              <dd className="mt-1 text-slate-900 dark:text-slate-100">
                {user.role_name} · {user.department}
              </dd>
            </div>
          </dl>
        </section>

        <section className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Permissions ({user.permissions.length})
          </h2>
          <p className="mt-3 font-mono text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {user.permissions.join(" · ")}
          </p>
        </section>

        <section className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Theme</h2>
          <div className="mt-4 grid grid-cols-2 gap-3 max-w-xs">
            <button
              type="button"
              onClick={() => setTheme("light")}
              className={`flex items-center justify-center gap-2 py-2 px-4 rounded-lg border text-xs font-medium transition-colors ${
                theme === "light"
                  ? "border-slate-900 bg-slate-900 text-white dark:border-slate-100 dark:bg-slate-100 dark:text-slate-950"
                  : "border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
              }`}
            >
              <Sun className="w-3.5 h-3.5" />
              Light
            </button>
            <button
              type="button"
              onClick={() => setTheme("dark")}
              className={`flex items-center justify-center gap-2 py-2 px-4 rounded-lg border text-xs font-medium transition-colors ${
                theme === "dark"
                  ? "border-slate-900 bg-slate-900 text-white dark:border-slate-100 dark:bg-slate-100 dark:text-slate-950"
                  : "border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
              }`}
            >
              <Moon className="w-3.5 h-3.5" />
              Dark
            </button>
          </div>
        </section>

        <section className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Sessions</h2>
          <div className="mt-4 flex flex-wrap gap-3">
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleLogout()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
            >
              <LogOut className="w-3.5 h-3.5" />
              {busyAction === "logout" ? "Signing out..." : "Sign Out"}
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleLogoutAll()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-xs font-medium text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-950/60 disabled:opacity-50"
            >
              <LogOut className="w-3.5 h-3.5" />
              {busyAction === "logout_all" ? "Signing out..." : "Sign Out All Devices"}
            </button>
          </div>
        </section>
      </div>
    </AppShell>
  );
}
