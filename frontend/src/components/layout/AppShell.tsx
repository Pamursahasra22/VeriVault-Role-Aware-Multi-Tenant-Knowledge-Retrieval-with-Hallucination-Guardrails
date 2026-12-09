"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Building2,
  ClipboardList,
  FileText,
  History,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  MessageSquare,
  Moon,
  Settings,
  ShieldAlert,
  Sun,
  Users,
  X,
} from "lucide-react";

import { useAuth } from "@/components/providers/AuthProvider";
import { useTheme } from "@/components/providers/ThemeProvider";

interface NavItem {
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  permission?: string;
}

const WORKSPACE_NAV: NavItem[] = [
  { label: "Assistant", href: "/assistant", icon: MessageSquare, permission: "chat:query" },
  { label: "History", href: "/history", icon: History, permission: "chat:query" },
  { label: "Documents", href: "/documents", icon: FileText, permission: "doc:read" },
];

const MONITORING_NAV: NavItem[] = [
  { label: "Dashboard", href: "/dashboard", icon: LayoutDashboard, permission: "analytics:read" },
  { label: "Analytics", href: "/analytics", icon: Activity, permission: "analytics:read" },
  { label: "Security", href: "/security", icon: ShieldAlert, permission: "security:read" },
  { label: "Audit Logs", href: "/audit-logs", icon: ClipboardList, permission: "audit:read" },
];

const ADMIN_NAV: NavItem[] = [
  { label: "Users", href: "/users", icon: Users, permission: "user:read" },
  { label: "Roles", href: "/roles", icon: KeyRound, permission: "role:read" },
  { label: "Organization", href: "/organization", icon: Building2, permission: "org:manage" },
  { label: "Settings", href: "/settings", icon: Settings },
];

interface AppShellProps {
  title: string;
  breadcrumb?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}

export function AppShell({ title, actions, children }: AppShellProps) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading, logout, hasPermission } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    if (!loading && !user) {
      router.replace("/login");
    }
  }, [loading, user, router]);

  if (loading || !user) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950">
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading...</p>
      </div>
    );
  }

  const renderNavSection = (heading: string, items: NavItem[]) => {
    const visible = items.filter((item) => !item.permission || hasPermission(item.permission));
    if (visible.length === 0) return null;

    return (
      <div>
        <p className="px-3 pb-1.5 text-[11px] font-medium text-slate-400 dark:text-slate-500">
          {heading}
        </p>
        <div className="space-y-0.5">
          {visible.map((item) => {
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={`flex items-center gap-2.5 px-3 py-2 text-sm rounded-lg transition-colors whitespace-nowrap ${
                  active
                    ? "bg-slate-900 text-white font-medium dark:bg-slate-100 dark:text-slate-950"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800/70 dark:hover:text-white"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0 opacity-80" />
                <span className="truncate">{item.label}</span>
              </Link>
            );
          })}
        </div>
      </div>
    );
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200/80 dark:border-slate-800">
        <Link
          href="/assistant"
          className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap"
        >
          VeriVault
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg"
          aria-label="Close menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="px-5 py-3 border-b border-slate-200/80 dark:border-slate-800">
        <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate font-mono">
          {user.organization_slug || user.organization_id.slice(0, 8)}
        </p>
        <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
          {user.role_name}
        </p>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-5 space-y-6">
        {renderNavSection("Workspace", WORKSPACE_NAV)}
        {renderNavSection("Monitoring", MONITORING_NAV)}
        {renderNavSection("Admin", ADMIN_NAV)}
      </nav>

      <div className="p-3.5 border-t border-slate-200/80 dark:border-slate-800 space-y-2.5">
        <div className="px-1.5">
          <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
            {user.full_name}
          </p>
          <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">{user.email}</p>
        </div>
        <div className="grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={toggleTheme}
            className="flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            {theme === "dark" ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            {theme === "dark" ? "Light" : "Dark"}
          </button>
          <button
            type="button"
            onClick={() => void logout()}
            className="flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            aria-label="Sign out"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950">
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-60 max-w-[85vw] h-full">{sidebarContent}</div>
          <div
            className="flex-1 bg-slate-950/40 backdrop-blur-[1px]"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-6 sm:px-8 bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 dark:text-slate-300 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-50 truncate">
              {title}
            </h1>
          </div>
          {actions && <div className="flex items-center gap-2.5 shrink-0">{actions}</div>}
        </header>

        <main className="flex-1 px-6 sm:px-8 py-6 sm:py-8 max-w-[1360px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
