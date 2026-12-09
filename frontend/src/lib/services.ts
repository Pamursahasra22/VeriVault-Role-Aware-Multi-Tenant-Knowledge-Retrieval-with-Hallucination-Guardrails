/** Typed domain API services mapping every Next.js workspace page directly to FastAPI v1 endpoints. */

import { apiFetchBlob, apiRequest } from "@/lib/api-client";
import type {
  AIPerformanceAnalytics,
  AnalyticsOverview,
  AuditLogListResponse,
  AuthUserProfile,
  ChatQueryResponse,
  ConfidentialityLevel,
  ConversationDetail,
  ConversationListResponse,
  DocumentItem,
  DocumentListResponse,
  DocumentStatusResponse,
  MessageResponse,
  OrganizationDetail,
  OrganizationGuardrailSettings,
  PermissionItem,
  RegisterOrganizationResponse,
  RoleItem,
  SecurityEventListResponse,
  TokenPairResponse,
  UserItem,
} from "@/types/api";

export interface LoginPayload {
  organization_slug: string;
  email: string;
  password: string;
}

export interface RegisterOrganizationPayload {
  organization_name: string;
  organization_slug: string;
  admin_full_name: string;
  admin_email: string;
  admin_password: string;
  department?: string;
}

export const authApi = {
  login: (payload: LoginPayload) =>
    apiRequest<TokenPairResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
      skipAuth: true,
    }),

  registerOrganization: (payload: RegisterOrganizationPayload) =>
    apiRequest<RegisterOrganizationResponse>("/auth/register-organization", {
      method: "POST",
      body: JSON.stringify(payload),
      skipAuth: true,
    }),

  getMe: () => apiRequest<AuthUserProfile>("/auth/me"),

  logout: (refreshToken: string | null) =>
    apiRequest<MessageResponse>("/auth/logout", {
      method: "POST",
      body: JSON.stringify({ refresh_token: refreshToken }),
    }),

  logoutAll: () =>
    apiRequest<MessageResponse>("/auth/logout-all", {
      method: "POST",
    }),
};

export const organizationApi = {
  getCurrent: () => apiRequest<OrganizationDetail>("/organizations/current"),

  updateCurrent: (payload: {
    name?: string;
    settings?: OrganizationGuardrailSettings;
  }) =>
    apiRequest<OrganizationDetail>("/organizations/current", {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
};

export const rolesApi = {
  list: () => apiRequest<RoleItem[]>("/roles"),

  listPermissionsCatalog: () =>
    apiRequest<PermissionItem[]>("/roles/permissions/catalog"),

  create: (payload: {
    name: string;
    description: string;
    is_admin_role?: boolean;
    permission_codes: string[];
  }) =>
    apiRequest<RoleItem>("/roles", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  update: (
    roleId: string,
    payload: {
      name?: string;
      description?: string;
      is_admin_role?: boolean;
      permission_codes?: string[];
    },
  ) =>
    apiRequest<RoleItem>(`/roles/${roleId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  remove: (roleId: string) =>
    apiRequest<MessageResponse>(`/roles/${roleId}`, {
      method: "DELETE",
    }),
};

export const usersApi = {
  list: () => apiRequest<UserItem[]>("/users"),

  create: (payload: {
    email: string;
    full_name: string;
    password: string;
    department: string;
    role_id: string;
  }) =>
    apiRequest<UserItem>("/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  update: (
    userId: string,
    payload: {
      full_name?: string;
      department?: string;
      role_id?: string;
      is_active?: boolean;
    },
  ) =>
    apiRequest<UserItem>(`/users/${userId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  deactivate: (userId: string) =>
    apiRequest<UserItem>(`/users/${userId}`, {
      method: "DELETE",
    }),
};

export const documentsApi = {
  list: (params?: { department?: string; status?: string }) => {
    const search = new URLSearchParams();
    if (params?.department) search.set("department", params.department);
    if (params?.status) search.set("status", params.status);
    const qs = search.toString();
    return apiRequest<DocumentListResponse>(`/documents${qs ? `?${qs}` : ""}`);
  },

  getStatus: (documentId: string) =>
    apiRequest<DocumentStatusResponse>(`/documents/${documentId}/status`),

  upload: (payload: {
    file: File;
    title: string;
    department: string;
    confidentiality_level: ConfidentialityLevel;
    allowed_role_ids: string[];
  }) => {
    const form = new FormData();
    form.append("file", payload.file);
    form.append("title", payload.title);
    form.append("department", payload.department);
    form.append("confidentiality_level", payload.confidentiality_level);
    form.append("allowed_role_ids", payload.allowed_role_ids.join(","));
    return apiRequest<DocumentItem>("/documents/upload", {
      method: "POST",
      body: form,
    });
  },

  update: (
    documentId: string,
    payload: {
      title?: string;
      department?: string;
      confidentiality_level?: ConfidentialityLevel;
      allowed_role_ids?: string[];
    },
  ) =>
    apiRequest<DocumentItem>(`/documents/${documentId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  reindex: (documentId: string) =>
    apiRequest<DocumentStatusResponse>(`/documents/${documentId}/reindex`, {
      method: "POST",
    }),

  remove: (documentId: string) =>
    apiRequest<MessageResponse>(`/documents/${documentId}`, {
      method: "DELETE",
    }),

  downloadBlob: (documentId: string) =>
    apiFetchBlob(`/documents/${documentId}/download`),
};

export const chatApi = {
  query: (payload: {
    query: string;
    conversation_id?: string | null;
    top_k?: number;
  }) =>
    apiRequest<ChatQueryResponse>("/chat/query", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listConversations: (
    limit = 50,
    scope: "mine" | "organization" = "mine",
    userId?: string,
  ) => {
    const search = new URLSearchParams({ limit: String(limit), scope });
    if (userId) search.set("user_id", userId);
    return apiRequest<ConversationListResponse>(`/chat/conversations?${search.toString()}`);
  },

  getConversation: (conversationId: string) =>
    apiRequest<ConversationDetail>(`/chat/conversations/${conversationId}`),

  deleteConversation: (conversationId: string) =>
    apiRequest<void>(`/chat/conversations/${conversationId}`, {
      method: "DELETE",
    }),
};

export const monitoringApi = {
  getAnalyticsOverview: (windowDays = 14) =>
    apiRequest<AnalyticsOverview>(`/monitoring/analytics/overview?window_days=${windowDays}`),

  getAIPerformance: (windowDays = 14) =>
    apiRequest<AIPerformanceAnalytics>(`/monitoring/ai-performance?window_days=${windowDays}`),

  listAuditLogs: (params: {
    action?: string;
    status?: string;
    user_id?: string;
    limit?: number;
    offset?: number;
  }) => {
    const search = new URLSearchParams();
    if (params.action) search.set("action", params.action);
    if (params.status) search.set("status", params.status);
    if (params.user_id) search.set("user_id", params.user_id);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined) search.set("offset", String(params.offset));
    return apiRequest<AuditLogListResponse>(`/monitoring/audit-logs?${search.toString()}`);
  },

  listSecurityEvents: (params: {
    event_type?: string;
    severity?: string;
    user_id?: string;
    limit?: number;
    offset?: number;
  }) => {
    const search = new URLSearchParams();
    if (params.event_type) search.set("event_type", params.event_type);
    if (params.severity) search.set("severity", params.severity);
    if (params.user_id) search.set("user_id", params.user_id);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined) search.set("offset", String(params.offset));
    return apiRequest<SecurityEventListResponse>(
      `/monitoring/security-events?${search.toString()}`,
    );
  },
};

export function getDocumentFormatLabel(mimeType: string, filename: string): string {
  const lowerMime = mimeType.toLowerCase();
  if (lowerMime.includes("pdf") || filename.toLowerCase().endsWith(".pdf")) return "PDF";
  if (
    lowerMime.includes("wordprocessingml") ||
    filename.toLowerCase().endsWith(".docx")
  ) {
    return "DOCX";
  }
  if (lowerMime.includes("csv") || filename.toLowerCase().endsWith(".csv")) return "CSV";
  if (lowerMime.startsWith("text/") || filename.toLowerCase().endsWith(".txt")) return "TXT";
  return "FILE";
}

export function isPdfDocument(mimeType: string, filename: string): boolean {
  return mimeType.toLowerCase() === "application/pdf" || filename.toLowerCase().endsWith(".pdf");
}
