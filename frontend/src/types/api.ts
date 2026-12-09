/** Strict TypeScript API contracts aligned 1:1 with FastAPI Pydantic v2 schemas (Phases 5-15). */

export interface TokenPairResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

export interface AuthUserProfile {
  user_id: string;
  organization_id: string;
  organization_slug: string | null;
  email: string;
  full_name: string;
  department: string;
  role_id: string;
  role_name: string;
  is_org_admin: boolean;
  permissions: string[];
  last_login_at: string | null;
}

export interface RegisterOrganizationResponse {
  organization_id: string;
  organization_name: string;
  organization_slug: string;
  seeded_roles: string[];
  admin_user: AuthUserProfile;
  tokens: TokenPairResponse;
}

export interface MessageResponse {
  message: string;
}

export interface OrganizationGuardrailSettings {
  min_faithfulness_score: number;
  min_entailment_probability: number;
  max_contradiction_probability: number;
  max_regeneration_attempts: number;
}

export interface OrganizationDetail {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
  settings: Partial<OrganizationGuardrailSettings>;
  created_at: string;
  updated_at: string;
}

export interface PermissionItem {
  id: string;
  code: string;
  category: string;
  description: string;
}

export interface RoleItem {
  id: string;
  organization_id: string;
  name: string;
  description: string;
  is_system_role: boolean;
  is_admin_role: boolean;
  permissions: string[];
  user_count: number;
  created_at: string;
}

export interface UserItem {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  department: string;
  role_id: string;
  role_name: string;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export type ConfidentialityLevel = "public" | "internal" | "confidential" | "restricted";
export type DocumentStatus = "pending" | "processing" | "ready" | "failed";

export interface DocumentItem {
  id: string;
  organization_id: string;
  uploaded_by: string | null;
  title: string;
  original_filename: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  department: string;
  confidentiality_level: ConfidentialityLevel;
  status: DocumentStatus;
  error_message: string | null;
  chunk_count: number;
  injection_risk_flagged: boolean;
  allowed_role_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface DocumentListResponse {
  items: DocumentItem[];
  total: number;
}

export interface DocumentStatusResponse {
  document_id: string;
  status: DocumentStatus;
  chunk_count: number;
  injection_risk_flagged: boolean;
  error_message: string | null;
  updated_at: string;
}

export interface CitationItem {
  source_tag: string;
  chunk_id: string;
  document_id: string;
  document_title: string;
  original_filename: string;
  page_number: number | null;
  chunk_index: number;
  department: string;
  confidentiality_level: string;
  excerpt: string;
  vector_similarity: number;
  hybrid_score: number;
  injection_risk_flagged: boolean;
}

export interface ClaimVerificationItem {
  claim_text: string;
  verdict: "supported" | "contradicted" | "not_supported";
  entailment_score: number;
  contradiction_score: number;
  neutral_score: number;
  best_source_tag: string | null;
  best_document_title: string | null;
  evidence_excerpt: string | null;
}

export interface VerificationSummary {
  verdict: "passed" | "regenerated_passed" | "rejected" | "fallback" | "skipped";
  faithfulness_score: number;
  total_claims: number;
  supported_claims: number;
  contradicted_claims: number;
  neutral_claims: number;
  regeneration_attempts: number;
  verification_latency_ms: number;
  claims: ClaimVerificationItem[];
}

export interface ChatQueryResponse {
  conversation_id: string;
  message_id: string;
  query: string;
  answer: string;
  response_status: "verified" | "regenerated_verified" | "fallback" | "direct";
  detected_intent: string;
  relevant_departments: string[];
  permission_decision: string;
  total_latency_ms: number;
  retrieval_latency_ms: number;
  generation_latency_ms: number;
  execution_trace: string[];
  citations: CitationItem[];
  verification: VerificationSummary | null;
}

export interface ConversationSummary {
  id: string;
  user_id: string;
  user_full_name: string | null;
  user_email: string | null;
  user_department: string | null;
  title: string;
  created_at: string;
  updated_at: string;
  message_count: number;
}

export interface ConversationListResponse {
  conversations: ConversationSummary[];
  total: number;
}

export interface ConversationMessage {
  id: string;
  sender: "user" | "assistant";
  content: string;
  response_status: string;
  latency_ms: number;
  citations: CitationItem[];
  created_at: string;
  verification: VerificationSummary | null;
}

export interface ConversationDetail {
  id: string;
  user_id: string;
  user_full_name: string | null;
  user_email: string | null;
  user_department: string | null;
  title: string;
  created_at: string;
  updated_at: string;
  messages: ConversationMessage[];
}

export interface DashboardKPIs {
  total_organizations: number;
  total_registered_users: number;
  total_uploaded_documents: number;
  total_questions_asked: number;
  successful_retrieval_requests: number;
  unauthorized_access_attempts: number;
  unsupported_answer_detection_count: number;
  average_faithfulness_score: number;
  average_response_time_ms: number;
  p95_response_latency_ms: number;
}

export interface AnalyticsOverview {
  window_days: number;
  kpis: DashboardKPIs;
  daily_ai_queries: Array<{
    date: string;
    total_queries: number;
    verified_queries: number;
    fallback_queries: number;
  }>;
  department_wise_usage: Array<{
    department: string;
    documents_count: number;
    queries_count: number;
  }>;
  verification_outcomes: Array<{
    verdict: string;
    count: number;
  }>;
  security_events: Array<{
    event_type: string;
    severity: string;
    count: number;
  }>;
  retrieval_activity: Array<{
    permission_decision: string;
    count: number;
    avg_latency_ms: number;
    avg_similarity: number;
  }>;
  system_performance: Array<{
    date: string;
    avg_response_ms: number;
    p95_response_ms: number;
    avg_retrieval_ms: number;
    avg_verification_ms: number;
    avg_faithfulness_score: number;
  }>;
}

export interface AIPerformanceAnalytics {
  window_days: number;
  total_verified_responses: number;
  total_claims_evaluated: number;
  supported_claims_total: number;
  contradicted_claims_total: number;
  neutral_claims_total: number;
  average_faithfulness_score: number;
  regeneration_triggered_count: number;
  regeneration_recovered_count: number;
  rejection_count: number;
  p50_response_latency_ms: number;
  p95_response_latency_ms: number;
  avg_retrieval_latency_ms: number;
  avg_verification_latency_ms: number;
  daily_trend: AnalyticsOverview["system_performance"];
}

export interface AuditLogItem {
  id: string;
  organization_id: string;
  user_id: string | null;
  user_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  status: "success" | "denied" | "failure";
  ip_address: string | null;
  user_agent: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLogItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface SecurityEventItem {
  id: string;
  organization_id: string | null;
  user_id: string | null;
  user_email: string | null;
  event_type: string;
  severity: "low" | "medium" | "high" | "critical";
  description: string;
  ip_address: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface SecurityEventListResponse {
  items: SecurityEventItem[];
  total: number;
  limit: number;
  offset: number;
  severity_counts: Record<string, number>;
}
