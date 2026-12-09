"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Pencil, Plus, Trash2, X } from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import { EmptyState, ErrorBanner, TableSkeleton } from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import { rolesApi } from "@/lib/services";
import type { PermissionItem, RoleItem } from "@/types/api";

export default function RolesManagementPage() {
  const { hasPermission } = useAuth();
  const canRead = hasPermission("role:read");
  const canManage = hasPermission("role:manage");

  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [permissions, setPermissions] = useState<PermissionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [modalMode, setModalMode] = useState<"create" | "edit" | null>(null);
  const [editingRole, setEditingRole] = useState<RoleItem | null>(null);
  const [roleName, setRoleName] = useState("");
  const [roleDescription, setRoleDescription] = useState("");
  const [selectedCodes, setSelectedCodes] = useState<string[]>(["doc:read", "chat:query"]);
  const [saving, setSaving] = useState(false);

  const loadData = useCallback(async () => {
    if (!canRead) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [rolesList, permsList] = await Promise.all([
        rolesApi.list(),
        rolesApi.listPermissionsCatalog(),
      ]);
      setRoles(rolesList);
      setPermissions(permsList);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load roles.");
    } finally {
      setLoading(false);
    }
  }, [canRead]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const toggleCode = (code: string) => {
    setSelectedCodes((prev) =>
      prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code],
    );
  };

  const openCreateModal = () => {
    setEditingRole(null);
    setRoleName("");
    setRoleDescription("");
    setSelectedCodes(["doc:read", "chat:query"]);
    setModalMode("create");
  };

  const openEditModal = (role: RoleItem) => {
    setEditingRole(role);
    setRoleName(role.name);
    setRoleDescription(role.description);
    setSelectedCodes([...role.permissions]);
    setModalMode("edit");
  };

  const handleSaveRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedCodes.length === 0) {
      setError("Select at least one permission.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      if (modalMode === "create") {
        await rolesApi.create({
          name: roleName.trim(),
          description: roleDescription.trim(),
          permission_codes: selectedCodes,
        });
      } else if (modalMode === "edit" && editingRole) {
        await rolesApi.update(editingRole.id, {
          name: editingRole.is_system_role ? undefined : roleName.trim(),
          description: roleDescription.trim(),
          permission_codes: selectedCodes,
        });
      }
      setModalMode(null);
      setEditingRole(null);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to save role.");
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteRole = async (role: RoleItem) => {
    setError(null);
    try {
      await rolesApi.remove(role.id);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete role.");
    }
  };

  return (
    <AppShell
      title="Roles"
      actions={
        canManage ? (
          <button
            type="button"
            onClick={openCreateModal}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            New Role
          </button>
        ) : undefined
      }
    >
      {!canRead ? (
        <EmptyState title="Access restricted" description="Role read permission required." />
      ) : (
        <div className="space-y-5">
          {error && <ErrorBanner message={error} onRetry={loadData} />}

          {loading ? (
            <TableSkeleton rows={6} />
          ) : roles.length === 0 ? (
            <EmptyState title="No roles" description="Create roles to manage access." />
          ) : (
            <div className="grid md:grid-cols-2 gap-4">
              {roles.map((role) => (
                <div
                  key={role.id}
                  className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col justify-between"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {role.name}
                      </h2>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                        {role.is_system_role ? "System" : "Custom"}
                        {role.is_admin_role ? " · Admin" : ""} · {role.user_count} users
                      </p>
                    </div>
                    {canManage && (
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => openEditModal(role)}
                          className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white transition-colors"
                          aria-label={`Edit ${role.name}`}
                        >
                          <Pencil className="w-4 h-4" />
                        </button>
                        {!role.is_system_role && (
                          <button
                            type="button"
                            onClick={() => void handleDeleteRole(role)}
                            className="p-1.5 rounded-lg text-slate-500 hover:bg-red-50 dark:hover:bg-red-950/40 hover:text-red-600 transition-colors"
                            aria-label={`Delete ${role.name}`}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="mt-4 pt-3 border-t border-slate-200/80 dark:border-slate-800">
                    <p className="font-mono text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                      {role.permissions.join(" · ") || "None"}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {modalMode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 backdrop-blur-[1px] p-4">
          <form
            onSubmit={handleSaveRole}
            className="max-w-lg w-full p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {modalMode === "create" ? "New Role" : `Edit ${editingRole?.name}`}
              </h2>
              <button
                type="button"
                onClick={() => setModalMode(null)}
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Name
              </label>
              <input
                type="text"
                required
                minLength={2}
                disabled={modalMode === "edit" && Boolean(editingRole?.is_system_role)}
                value={roleName}
                onChange={(e) => setRoleName(e.target.value)}
                placeholder="Compliance Auditor"
                className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 disabled:opacity-60"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Description
              </label>
              <input
                type="text"
                value={roleDescription}
                onChange={(e) => setRoleDescription(e.target.value)}
                placeholder="Optional note"
                className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>

            <div>
              <p className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Permissions ({selectedCodes.length})
              </p>
              <div className="grid sm:grid-cols-2 gap-2 max-h-56 overflow-y-auto p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                {permissions.map((perm) => (
                  <label key={perm.code} className="flex items-center gap-2 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={selectedCodes.includes(perm.code)}
                      onChange={() => toggleCode(perm.code)}
                    />
                    <span className="font-mono">{perm.code}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setModalMode(null)}
                className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg disabled:opacity-60"
              >
                {saving ? "Saving..." : "Save"}
              </button>
            </div>
          </form>
        </div>
      )}
    </AppShell>
  );
}
