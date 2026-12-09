"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Eye, Pencil, RefreshCw, ShieldAlert, Trash2, Upload, X } from "lucide-react";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/components/providers/AuthProvider";
import {
  EmptyState,
  ErrorBanner,
  SemanticStatusText,
  TableSkeleton,
} from "@/components/ui/StateViews";
import { ApiClientError } from "@/lib/api-client";
import {
  documentsApi,
  getDocumentFormatLabel,
  isPdfDocument,
  rolesApi,
} from "@/lib/services";
import type { ConfidentialityLevel, DocumentItem, RoleItem } from "@/types/api";

const DEPARTMENTS = [
  "HR",
  "Finance",
  "Engineering",
  "Legal",
  "IT",
  "Security",
  "Operations",
  "Sales",
  "General",
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function DocumentManagementPage() {
  const { user, hasPermission } = useAuth();
  const canRead = hasPermission("doc:read");
  const canUpload = hasPermission("doc:upload");
  const canUpdate = hasPermission("doc:update");
  const canDelete = hasPermission("doc:delete");

  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [deptFilter, setDeptFilter] = useState("All");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Upload modal state
  const [showUpload, setShowUpload] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [department, setDepartment] = useState("HR");
  const [confidentiality, setConfidentiality] =
    useState<ConfidentialityLevel>("confidential");
  const [allowedRoles, setAllowedRoles] = useState<string[]>([]);
  const [uploading, setUploading] = useState(false);

  // Edit metadata & RLS policy modal state
  const [editingDoc, setEditingDoc] = useState<DocumentItem | null>(null);
  const [editTitle, setEditTitle] = useState("");
  const [editDepartment, setEditDepartment] = useState("General");
  const [editConfidentiality, setEditConfidentiality] =
    useState<ConfidentialityLevel>("internal");
  const [editAllowedRoles, setEditAllowedRoles] = useState<string[]>([]);
  const [savingEdit, setSavingEdit] = useState(false);

  // Sandboxed PDF preview modal state
  const [previewDoc, setPreviewDoc] = useState<DocumentItem | null>(null);
  const [previewBlobUrl, setPreviewBlobUrl] = useState<string | null>(null);

  const loadDocuments = useCallback(
    async (silent = false) => {
      if (!canRead) {
        if (!silent) setLoading(false);
        return;
      }
      if (!silent) setLoading(true);
      setError(null);
      try {
        const docRes = await documentsApi.list();
        setDocuments(docRes.items);
      } catch (err) {
        setError(err instanceof ApiClientError ? err.message : "Failed to load documents.");
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [canRead],
  );

  useEffect(() => {
    void loadDocuments();
    if (hasPermission("role:read")) {
      rolesApi
        .list()
        .then((res) => setRoles(res))
        .catch(() => {});
    }
  }, [loadDocuments, hasPermission]);

  useEffect(() => {
    const hasInFlight = documents.some(
      (d) => d.status === "pending" || d.status === "processing",
    );
    if (!hasInFlight) return;
    const timer = window.setInterval(() => {
      void loadDocuments(true);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [documents, loadDocuments]);

  useEffect(() => {
    return () => {
      if (previewBlobUrl) URL.revokeObjectURL(previewBlobUrl);
    };
  }, [previewBlobUrl]);

  const openUploadModal = () => {
    setError(null);
    setAllowedRoles(user ? [user.role_id] : []);
    setShowUpload(true);
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Please select a PDF, DOCX, TXT, or CSV file.");
      return;
    }
    const targetRoles =
      allowedRoles.length > 0 ? allowedRoles : user ? [user.role_id] : [];
    if (targetRoles.length === 0) {
      setError("Select at least one authorized role for PostgreSQL RLS access control.");
      return;
    }
    setUploading(true);
    setError(null);
    try {
      await documentsApi.upload({
        file,
        title: title.trim() || file.name,
        department,
        confidentiality_level: confidentiality,
        allowed_role_ids: targetRoles,
      });
      setShowUpload(false);
      setFile(null);
      setTitle("");
      setAllowedRoles([]);
      await loadDocuments();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Document upload failed.");
    } finally {
      setUploading(false);
    }
  };

  const openEditModal = (doc: DocumentItem) => {
    setEditingDoc(doc);
    setEditTitle(doc.title);
    setEditDepartment(doc.department);
    setEditConfidentiality(doc.confidentiality_level);
    setEditAllowedRoles([...doc.allowed_role_ids]);
  };

  const handleUpdateDocument = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingDoc) return;
    if (editAllowedRoles.length === 0) {
      setError("At least one authorized role must remain assigned to a document.");
      return;
    }
    setSavingEdit(true);
    setError(null);
    try {
      await documentsApi.update(editingDoc.id, {
        title: editTitle.trim(),
        department: editDepartment,
        confidentiality_level: editConfidentiality,
        allowed_role_ids: editAllowedRoles,
      });
      setEditingDoc(null);
      await loadDocuments(true);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to update document policy.",
      );
    } finally {
      setSavingEdit(false);
    }
  };

  const handlePreviewPdf = async (doc: DocumentItem) => {
    setError(null);
    try {
      const blob = await documentsApi.downloadBlob(doc.id);
      if (previewBlobUrl) URL.revokeObjectURL(previewBlobUrl);
      setPreviewBlobUrl(URL.createObjectURL(blob));
      setPreviewDoc(doc);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Unable to load document preview.",
      );
    }
  };

  const handleReindex = async (docId: string) => {
    setError(null);
    try {
      await documentsApi.reindex(docId);
      await loadDocuments(true);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to queue document re-indexing.",
      );
    }
  };

  const handleDelete = async (docId: string) => {
    setError(null);
    try {
      await documentsApi.remove(docId);
      await loadDocuments();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete document.");
    }
  };

  const departments = ["All", ...Array.from(new Set(documents.map((d) => d.department)))];
  const visibleDocs =
    deptFilter === "All"
      ? documents
      : documents.filter((d) => d.department === deptFilter);

  const statusTone = (status: DocumentItem["status"]) => {
    if (status === "ready") return "success";
    if (status === "failed") return "danger";
    return "warning";
  };

  return (
    <AppShell
      title="Document Repository"
      breadcrumb="Knowledge Workspace / Documents"
      actions={
        canUpload ? (
          <button
            type="button"
            onClick={openUploadModal}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap"
          >
            <Upload className="w-3.5 h-3.5" />
            Upload Document
          </button>
        ) : undefined
      }
    >
      {!canRead ? (
        <EmptyState
          title="Document repository restricted"
          description="Your assigned role does not include the doc:read permission required to access organizational documents."
        />
      ) : (
        <div className="space-y-6">
          {error && <ErrorBanner message={error} onRetry={() => void loadDocuments()} />}

          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 overflow-x-auto">
              {departments.map((dept) => (
                <button
                  key={dept}
                  type="button"
                  onClick={() => setDeptFilter(dept)}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    deptFilter === dept
                      ? "bg-white dark:bg-slate-900 text-slate-950 dark:text-slate-50 shadow-sm"
                      : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                  }`}
                >
                  {dept}
                </button>
              ))}
            </div>
            <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {visibleDocs.length} authorized document(s)
            </p>
          </div>

          {loading ? (
            <TableSkeleton rows={5} />
          ) : visibleDocs.length === 0 ? (
            <EmptyState
              title="No authorized documents available"
              description="Upload PDF, DOCX, TXT, or CSV documents with role access policies to begin indexing."
              action={
                canUpload ? (
                  <button
                    type="button"
                    onClick={openUploadModal}
                    className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg transition-colors"
                  >
                    <Upload className="w-4 h-4" />
                    Upload First Document
                  </button>
                ) : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-200/90 dark:border-slate-800 bg-white dark:bg-slate-900">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200/90 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-3.5 px-5">Document</th>
                    <th className="py-3.5 px-5">Department</th>
                    <th className="py-3.5 px-5">Classification</th>
                    <th className="py-3.5 px-5">Indexing Status</th>
                    <th className="py-3.5 px-5 text-right">Chunks</th>
                    <th className="py-3.5 px-5 text-right">Size</th>
                    <th className="py-3.5 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/80 dark:divide-slate-800">
                  {visibleDocs.map((doc) => {
                    const fmt = getDocumentFormatLabel(doc.mime_type, doc.original_filename);
                    const pdf = isPdfDocument(doc.mime_type, doc.original_filename);
                    return (
                      <tr
                        key={doc.id}
                        className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                      >
                        <td className="py-4 px-5">
                          <div className="flex items-center gap-2.5">
                            <p className="font-medium text-slate-950 dark:text-slate-50">
                              {doc.title}
                            </p>
                            {doc.injection_risk_flagged && (
                              <span
                                className="inline-flex items-center gap-1 text-xs font-medium text-amber-700 dark:text-amber-400"
                                title="Indirect prompt-injection patterns detected during extraction"
                              >
                                <ShieldAlert className="w-3.5 h-3.5" />
                                Injection Risk
                              </span>
                            )}
                          </div>
                          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 font-mono">
                            {doc.original_filename} · {fmt} · {doc.allowed_role_ids.length} role(s)
                          </p>
                        </td>
                        <td className="py-4 px-5 text-slate-700 dark:text-slate-300">
                          {doc.department}
                        </td>
                        <td className="py-4 px-5 text-xs capitalize text-slate-700 dark:text-slate-300">
                          {doc.confidentiality_level}
                        </td>
                        <td className="py-4 px-5">
                          <SemanticStatusText
                            label={
                              doc.status === "ready"
                                ? "Ready"
                                : doc.status === "processing"
                                  ? "Indexing..."
                                  : doc.status === "pending"
                                    ? "Queued"
                                    : "Failed"
                            }
                            tone={statusTone(doc.status)}
                          />
                        </td>
                        <td className="py-4 px-5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                          {doc.chunk_count}
                        </td>
                        <td className="py-4 px-5 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                          {formatBytes(doc.file_size_bytes)}
                        </td>
                        <td className="py-4 px-5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {pdf && (
                              <button
                                type="button"
                                onClick={() => void handlePreviewPdf(doc)}
                                className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-950 dark:hover:text-white transition-colors"
                                title="Preview PDF"
                              >
                                <Eye className="w-4 h-4" />
                              </button>
                            )}
                            {canUpdate && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => openEditModal(doc)}
                                  className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-950 dark:hover:text-white transition-colors"
                                  title="Edit metadata & RLS policies"
                                >
                                  <Pencil className="w-4 h-4" />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => void handleReindex(doc.id)}
                                  className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-950 dark:hover:text-white transition-colors"
                                  title="Re-index embeddings"
                                >
                                  <RefreshCw className="w-4 h-4" />
                                </button>
                              </>
                            )}
                            {canDelete && (
                              <button
                                type="button"
                                onClick={() => void handleDelete(doc.id)}
                                className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-red-50 dark:hover:bg-red-950/40 hover:text-red-600 transition-colors"
                                title="Delete document"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Secure Document Upload Modal */}
      {showUpload && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-[1px] p-4">
          <form
            onSubmit={handleUpload}
            className="max-w-lg w-full p-7 sm:p-8 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-5"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-200/80 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-950 dark:text-slate-50">
                Upload Confidential Document
              </h2>
              <button
                type="button"
                onClick={() => setShowUpload(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                File (PDF, DOCX, TXT, CSV · Max 50 MB)
              </label>
              <div className="p-4 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/50">
                <input
                  type="file"
                  required
                  accept=".pdf,.docx,.txt,.csv"
                  onChange={(e) => {
                    const chosen = e.target.files?.[0] || null;
                    setFile(chosen);
                    if (chosen && !title) setTitle(chosen.name.replace(/\.[^.]+$/, ""));
                  }}
                  className="w-full text-xs text-slate-600 dark:text-slate-300"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                Document Title
              </label>
              <input
                type="text"
                required
                minLength={2}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="HR Leave Policy 2026"
                className="w-full px-4 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Department
                </label>
                <select
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                  className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  {DEPARTMENTS.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Classification Level
                </label>
                <select
                  value={confidentiality}
                  onChange={(e) =>
                    setConfidentiality(e.target.value as ConfidentialityLevel)
                  }
                  className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="public">Public</option>
                  <option value="internal">Internal</option>
                  <option value="confidential">Confidential</option>
                  <option value="restricted">Restricted</option>
                </select>
              </div>
            </div>

            {roles.length > 0 && (
              <div>
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Authorized Roles (enforced via PostgreSQL RLS)
                </p>
                <div className="grid grid-cols-2 gap-2.5 max-h-40 overflow-y-auto p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                  {roles.map((role) => (
                    <label key={role.id} className="flex items-center gap-2 text-xs cursor-pointer">
                      <input
                        type="checkbox"
                        checked={allowedRoles.includes(role.id)}
                        onChange={() =>
                          setAllowedRoles((prev) =>
                            prev.includes(role.id)
                              ? prev.filter((id) => id !== role.id)
                              : [...prev, role.id],
                          )
                        }
                      />
                      <span className="truncate">{role.name}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-3 pt-3 border-t border-slate-200/80 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setShowUpload(false)}
                className="px-4 py-2.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={uploading}
                className="px-5 py-2.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg disabled:opacity-60"
              >
                {uploading ? "Uploading & Validating..." : "Upload & Index"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Edit Document Metadata & RLS Access Policy Modal */}
      {editingDoc && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-[1px] p-4">
          <form
            onSubmit={handleUpdateDocument}
            className="max-w-lg w-full p-7 sm:p-8 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-5"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-200/80 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-950 dark:text-slate-50">
                Edit Document Policy &amp; Metadata
              </h2>
              <button
                type="button"
                onClick={() => setEditingDoc(null)}
                className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                Document Title
              </label>
              <input
                type="text"
                required
                minLength={2}
                value={editTitle}
                onChange={(e) => setEditTitle(e.target.value)}
                className="w-full px-4 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Department
                </label>
                <select
                  value={editDepartment}
                  onChange={(e) => setEditDepartment(e.target.value)}
                  className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  {DEPARTMENTS.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Classification Level
                </label>
                <select
                  value={editConfidentiality}
                  onChange={(e) =>
                    setEditConfidentiality(e.target.value as ConfidentialityLevel)
                  }
                  className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="public">Public</option>
                  <option value="internal">Internal</option>
                  <option value="confidential">Confidential</option>
                  <option value="restricted">Restricted</option>
                </select>
              </div>
            </div>

            {roles.length > 0 && (
              <div>
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Authorized Roles ({editAllowedRoles.length} selected)
                </p>
                <div className="grid grid-cols-2 gap-2.5 max-h-40 overflow-y-auto p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                  {roles.map((role) => (
                    <label key={role.id} className="flex items-center gap-2 text-xs cursor-pointer">
                      <input
                        type="checkbox"
                        checked={editAllowedRoles.includes(role.id)}
                        onChange={() =>
                          setEditAllowedRoles((prev) =>
                            prev.includes(role.id)
                              ? prev.filter((id) => id !== role.id)
                              : [...prev, role.id],
                          )
                        }
                      />
                      <span className="truncate">{role.name}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-3 pt-3 border-t border-slate-200/80 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setEditingDoc(null)}
                className="px-4 py-2.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingEdit}
                className="px-5 py-2.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-lg disabled:opacity-60"
              >
                {savingEdit ? "Saving Policy..." : "Save Policy"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Sandboxed PDF Preview Modal */}
      {previewDoc && previewBlobUrl && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 backdrop-blur-[1px] p-4">
          <div className="max-w-5xl w-full h-[85vh] flex flex-col rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-slate-950 dark:text-slate-50 truncate">
                  {previewDoc.title}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {previewDoc.department} · {previewDoc.confidentiality_level} · Sandboxed PDF Preview
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setPreviewDoc(null);
                  if (previewBlobUrl) URL.revokeObjectURL(previewBlobUrl);
                  setPreviewBlobUrl(null);
                }}
                className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <iframe
              src={previewBlobUrl}
              title={`Preview of ${previewDoc.title}`}
              sandbox=""
              className="flex-1 w-full bg-slate-100 dark:bg-slate-950"
            />
          </div>
        </div>
      )}
    </AppShell>
  );
}
