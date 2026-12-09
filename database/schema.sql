-- =============================================================================
-- Enterprise Role-Aware Multi-Tenant Knowledge Retrieval Platform
-- Complete PostgreSQL 16 + pgvector + Row-Level Security Schema (schema.sql)
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- 1. Extensions
-- -----------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

-- -----------------------------------------------------------------------------
-- 2. Non-Superuser Runtime Role (Safety Guard if init script was not run)
-- -----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_app_user') THEN
        CREATE ROLE rag_app_user
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'CHANGE_ME_STRONG_APP_USER_PASSWORD_32';
    END IF;
END
$$;

-- -----------------------------------------------------------------------------
-- 3. Updated-At Trigger Function
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 4. Fail-Closed Session Context Helper Functions (Used by RLS Policies)
--    Backend binds these per transaction via:
--      SET LOCAL app.current_org_id   = '<uuid>';
--      SET LOCAL app.current_user_id  = '<uuid>';
--      SET LOCAL app.current_role_ids = '<uuid1>,<uuid2>';
--      SET LOCAL app.is_org_admin     = 'true' | 'false';
--    If unset, every helper returns NULL / FALSE / empty array (fail-closed).
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_current_org_id()
RETURNS UUID AS $$
DECLARE
    raw_val TEXT;
BEGIN
    raw_val := NULLIF(current_setting('app.current_org_id', true), '');
    IF raw_val IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN raw_val::UUID;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN NULL;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION app_current_user_id()
RETURNS UUID AS $$
DECLARE
    raw_val TEXT;
BEGIN
    raw_val := NULLIF(current_setting('app.current_user_id', true), '');
    IF raw_val IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN raw_val::UUID;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN NULL;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION app_current_role_ids()
RETURNS UUID[] AS $$
DECLARE
    raw_val TEXT;
BEGIN
    raw_val := NULLIF(current_setting('app.current_role_ids', true), '');
    IF raw_val IS NULL THEN
        RETURN ARRAY[]::UUID[];
    END IF;
    RETURN string_to_array(raw_val, ',')::UUID[];
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN ARRAY[]::UUID[];
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION app_is_org_admin()
RETURNS BOOLEAN AS $$
BEGIN
    RETURN COALESCE(NULLIF(current_setting('app.is_org_admin', true), ''), 'false')::BOOLEAN;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN FALSE;
END;
$$ LANGUAGE plpgsql STABLE;

-- -----------------------------------------------------------------------------
-- 5. Core Normalized Tables (14 Tables)
-- -----------------------------------------------------------------------------

-- 5.1 organizations
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(200) NOT NULL,
    slug VARCHAR(100) NOT NULL,
    settings JSONB NOT NULL DEFAULT '{
        "min_faithfulness_score": 0.85,
        "max_contradiction_probability": 0.50,
        "min_entailment_probability": 0.60,
        "max_regeneration_attempts": 2
    }'::JSONB,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_organizations_slug UNIQUE (slug)
);

-- 5.2 roles (Built-in per-org seeded roles + custom organization roles)
CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_system_role BOOLEAN NOT NULL DEFAULT FALSE,
    is_admin_role BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_roles_org_name UNIQUE (organization_id, name)
);

-- 5.3 permissions (Global catalog of atomic RBAC permissions)
CREATE TABLE IF NOT EXISTS permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(100) NOT NULL,
    category VARCHAR(50) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_permissions_code UNIQUE (code)
);

-- 5.4 role_permissions (Tenant-scoped mapping between roles and permissions)
CREATE TABLE IF NOT EXISTS role_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_role_permissions_pair UNIQUE (role_id, permission_id)
);

-- 5.5 users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(200) NOT NULL,
    department VARCHAR(100) NOT NULL DEFAULT 'General',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    token_version INTEGER NOT NULL DEFAULT 1,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_users_org_email UNIQUE (organization_id, email),
    CONSTRAINT ck_users_token_version_positive CHECK (token_version >= 1)
);

-- 5.6 documents
CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    uploaded_by UUID REFERENCES users(id) ON DELETE SET NULL,
    title VARCHAR(300) NOT NULL,
    original_filename VARCHAR(300) NOT NULL,
    mime_type VARCHAR(150) NOT NULL,
    file_size_bytes BIGINT NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    storage_path TEXT NOT NULL,
    department VARCHAR(100) NOT NULL DEFAULT 'General',
    confidentiality_level VARCHAR(30) NOT NULL DEFAULT 'internal',
    status VARCHAR(30) NOT NULL DEFAULT 'pending',
    error_message TEXT,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    injection_risk_flagged BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_documents_org_sha256 UNIQUE (organization_id, sha256_hash),
    CONSTRAINT ck_documents_file_size_positive CHECK (file_size_bytes > 0),
    CONSTRAINT ck_documents_chunk_count_nonneg CHECK (chunk_count >= 0),
    CONSTRAINT ck_documents_confidentiality CHECK (
        confidentiality_level IN ('public', 'internal', 'confidential', 'restricted')
    ),
    CONSTRAINT ck_documents_status CHECK (
        status IN ('pending', 'processing', 'ready', 'failed')
    )
);

-- 5.7 document_access_policies (Controls which roles can read each document)
CREATE TABLE IF NOT EXISTS document_access_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    can_read BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_doc_access_policy UNIQUE (document_id, role_id)
);

-- 5.8 document_chunks (Vector-indexed text passages preserving security metadata)
CREATE TABLE IF NOT EXISTS document_chunks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL,
    content TEXT NOT NULL,
    token_count INTEGER NOT NULL DEFAULT 0,
    page_number INTEGER,
    department VARCHAR(100) NOT NULL DEFAULT 'General',
    confidentiality_level VARCHAR(30) NOT NULL DEFAULT 'internal',
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    embedding vector(384) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_document_chunks_doc_idx UNIQUE (document_id, chunk_index),
    CONSTRAINT ck_document_chunks_idx_nonneg CHECK (chunk_index >= 0),
    CONSTRAINT ck_document_chunks_token_nonneg CHECK (token_count >= 0),
    CONSTRAINT ck_document_chunks_confidentiality CHECK (
        confidentiality_level IN ('public', 'internal', 'confidential', 'restricted')
    )
);

-- 5.9 conversations
CREATE TABLE IF NOT EXISTS conversations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(300) NOT NULL DEFAULT 'New Conversation',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5.10 messages
CREATE TABLE IF NOT EXISTS messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender VARCHAR(20) NOT NULL,
    content TEXT NOT NULL,
    citations JSONB NOT NULL DEFAULT '[]'::JSONB,
    response_status VARCHAR(30) NOT NULL DEFAULT 'verified',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_messages_sender CHECK (sender IN ('user', 'assistant')),
    CONSTRAINT ck_messages_status CHECK (
        response_status IN ('verified', 'regenerated_verified', 'fallback', 'direct', 'user_query')
    ),
    CONSTRAINT ck_messages_latency_nonneg CHECK (latency_ms >= 0)
);

-- 5.11 retrieval_logs
CREATE TABLE IF NOT EXISTS retrieval_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    message_id UUID REFERENCES messages(id) ON DELETE SET NULL,
    query_text TEXT NOT NULL,
    detected_intent VARCHAR(50) NOT NULL DEFAULT 'knowledge_lookup',
    detected_departments TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    retrieved_document_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
    retrieved_chunk_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
    retrieved_count INTEGER NOT NULL DEFAULT 0,
    top_similarity_score REAL,
    permission_decision VARCHAR(30) NOT NULL DEFAULT 'allowed',
    retrieval_latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_retrieval_logs_count_nonneg CHECK (retrieved_count >= 0),
    CONSTRAINT ck_retrieval_logs_latency_nonneg CHECK (retrieval_latency_ms >= 0),
    CONSTRAINT ck_retrieval_logs_decision CHECK (
        permission_decision IN ('allowed', 'no_authorized_evidence', 'denied', 'skipped')
    )
);

-- 5.12 verification_results (Claim-level DeBERTa-v3 NLI verification telemetry)
CREATE TABLE IF NOT EXISTS verification_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    claims JSONB NOT NULL DEFAULT '[]'::JSONB,
    total_claims INTEGER NOT NULL DEFAULT 0,
    supported_claims INTEGER NOT NULL DEFAULT 0,
    contradicted_claims INTEGER NOT NULL DEFAULT 0,
    neutral_claims INTEGER NOT NULL DEFAULT 0,
    faithfulness_score REAL NOT NULL DEFAULT 0.0,
    verdict VARCHAR(30) NOT NULL,
    regeneration_attempts INTEGER NOT NULL DEFAULT 0,
    verification_latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_verification_claims_nonneg CHECK (
        total_claims >= 0
        AND supported_claims >= 0
        AND contradicted_claims >= 0
        AND neutral_claims >= 0
    ),
    CONSTRAINT ck_verification_faithfulness_range CHECK (
        faithfulness_score >= 0.0 AND faithfulness_score <= 1.0
    ),
    CONSTRAINT ck_verification_verdict CHECK (
        verdict IN ('passed', 'regenerated_passed', 'rejected', 'fallback', 'skipped')
    ),
    CONSTRAINT ck_verification_retries_nonneg CHECK (regeneration_attempts >= 0),
    CONSTRAINT ck_verification_latency_nonneg CHECK (verification_latency_ms >= 0)
);

-- 5.13 audit_logs (Append-only organizational audit trail)
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(100) NOT NULL,
    resource_id UUID,
    status VARCHAR(30) NOT NULL DEFAULT 'success',
    ip_address VARCHAR(64),
    user_agent TEXT,
    details JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_audit_logs_status CHECK (status IN ('success', 'denied', 'failure'))
);

-- 5.14 security_events (Append-only threat, anomaly, and policy violation log)
CREATE TABLE IF NOT EXISTS security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type VARCHAR(80) NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'medium',
    description TEXT NOT NULL,
    ip_address VARCHAR(64),
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_security_events_severity CHECK (
        severity IN ('low', 'medium', 'high', 'critical')
    )
);

-- -----------------------------------------------------------------------------
-- 6. Triggers for updated_at Maintenance
-- -----------------------------------------------------------------------------
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['organizations', 'roles', 'users', 'documents', 'conversations']
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS trg_%I_updated_at ON %I;', tbl, tbl);
        EXECUTE format(
            'CREATE TRIGGER trg_%I_updated_at BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION set_updated_at();',
            tbl, tbl
        );
    END LOOP;
END
$$;

-- -----------------------------------------------------------------------------
-- 7. Performance & Vector Indexes
-- -----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_roles_org ON roles (organization_id);
CREATE INDEX IF NOT EXISTS idx_role_permissions_org_role ON role_permissions (organization_id, role_id);
CREATE INDEX IF NOT EXISTS idx_users_org_role ON users (organization_id, role_id);
CREATE INDEX IF NOT EXISTS idx_users_org_department ON users (organization_id, department);

CREATE INDEX IF NOT EXISTS idx_documents_org_status ON documents (organization_id, status);
CREATE INDEX IF NOT EXISTS idx_documents_org_department ON documents (organization_id, department);
CREATE INDEX IF NOT EXISTS idx_doc_policies_org_role_doc
    ON document_access_policies (organization_id, role_id, document_id)
    WHERE can_read = TRUE;

CREATE INDEX IF NOT EXISTS idx_document_chunks_org_doc ON document_chunks (organization_id, document_id);
CREATE INDEX IF NOT EXISTS idx_document_chunks_org_dept ON document_chunks (organization_id, department);
CREATE INDEX IF NOT EXISTS idx_document_chunks_embedding_hnsw
    ON document_chunks
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

CREATE INDEX IF NOT EXISTS idx_conversations_org_user ON conversations (organization_id, user_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_org_conv ON messages (organization_id, conversation_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_retrieval_logs_org_created ON retrieval_logs (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_results_org_created ON verification_results (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_results_message ON verification_results (message_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON audit_logs (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_org_sev_created
    ON security_events (organization_id, severity, created_at DESC);

-- -----------------------------------------------------------------------------
-- 8. Row-Level Security (RLS) Enablement & Policies
--    FORCE ROW LEVEL SECURITY guarantees even table owners (except superuser)
--    cannot bypass tenant policies.
-- -----------------------------------------------------------------------------
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;

ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;

ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_permissions FORCE ROW LEVEL SECURITY;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

ALTER TABLE document_access_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_access_policies FORCE ROW LEVEL SECURITY;

ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_chunks FORCE ROW LEVEL SECURITY;

ALTER TABLE conversations ENABLE ROW LEVEL SECURITY;
ALTER TABLE conversations FORCE ROW LEVEL SECURITY;

ALTER TABLE messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE messages FORCE ROW LEVEL SECURITY;

ALTER TABLE retrieval_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE retrieval_logs FORCE ROW LEVEL SECURITY;

ALTER TABLE verification_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE verification_results FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;

-- 8.1 Tenant-only isolation policies
DROP POLICY IF EXISTS organizations_tenant_isolation ON organizations;
CREATE POLICY organizations_tenant_isolation ON organizations
    FOR ALL
    USING (id = app_current_org_id())
    WITH CHECK (id = app_current_org_id());

DROP POLICY IF EXISTS roles_tenant_isolation ON roles;
CREATE POLICY roles_tenant_isolation ON roles
    FOR ALL
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS role_permissions_tenant_isolation ON role_permissions;
CREATE POLICY role_permissions_tenant_isolation ON role_permissions
    FOR ALL
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS users_tenant_isolation ON users;
CREATE POLICY users_tenant_isolation ON users
    FOR ALL
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS doc_policies_tenant_isolation ON document_access_policies;
CREATE POLICY doc_policies_tenant_isolation ON document_access_policies
    FOR ALL
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

-- 8.2 Role-Aware Tenant Isolation on documents (CRITICAL: DB-layer authorization)
DROP POLICY IF EXISTS documents_tenant_role_select ON documents;
CREATE POLICY documents_tenant_role_select ON documents
    FOR SELECT
    USING (
        organization_id = app_current_org_id()
        AND (
            app_is_org_admin()
            OR uploaded_by = app_current_user_id()
            OR EXISTS (
                SELECT 1
                FROM document_access_policies dap
                WHERE dap.document_id = documents.id
                  AND dap.organization_id = app_current_org_id()
                  AND dap.can_read = TRUE
                  AND dap.role_id = ANY(app_current_role_ids())
            )
        )
    );

DROP POLICY IF EXISTS documents_tenant_write ON documents;
CREATE POLICY documents_tenant_write ON documents
    FOR INSERT
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS documents_tenant_update ON documents;
CREATE POLICY documents_tenant_update ON documents
    FOR UPDATE
    USING (
        organization_id = app_current_org_id()
        AND (app_is_org_admin() OR uploaded_by = app_current_user_id())
    )
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS documents_tenant_delete ON documents;
CREATE POLICY documents_tenant_delete ON documents
    FOR DELETE
    USING (
        organization_id = app_current_org_id()
        AND (app_is_org_admin() OR uploaded_by = app_current_user_id())
    );

-- 8.3 Role-Aware Tenant Isolation on document_chunks (CRITICAL: Secure RAG Layer)
DROP POLICY IF EXISTS document_chunks_tenant_role_select ON document_chunks;
CREATE POLICY document_chunks_tenant_role_select ON document_chunks
    FOR SELECT
    USING (
        organization_id = app_current_org_id()
        AND (
            app_is_org_admin()
            OR EXISTS (
                SELECT 1
                FROM document_access_policies dap
                WHERE dap.document_id = document_chunks.document_id
                  AND dap.organization_id = app_current_org_id()
                  AND dap.can_read = TRUE
                  AND dap.role_id = ANY(app_current_role_ids())
            )
        )
    );

DROP POLICY IF EXISTS document_chunks_tenant_insert ON document_chunks;
CREATE POLICY document_chunks_tenant_insert ON document_chunks
    FOR INSERT
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS document_chunks_tenant_delete ON document_chunks;
CREATE POLICY document_chunks_tenant_delete ON document_chunks
    FOR DELETE
    USING (organization_id = app_current_org_id() AND app_is_org_admin());

-- 8.4 User + Tenant Isolation on Conversations & Messages
DROP POLICY IF EXISTS conversations_tenant_user_isolation ON conversations;
CREATE POLICY conversations_tenant_user_isolation ON conversations
    FOR ALL
    USING (
        organization_id = app_current_org_id()
        AND (app_is_org_admin() OR user_id = app_current_user_id())
    )
    WITH CHECK (
        organization_id = app_current_org_id()
        AND user_id = app_current_user_id()
    );

DROP POLICY IF EXISTS messages_tenant_user_isolation ON messages;
CREATE POLICY messages_tenant_user_isolation ON messages
    FOR ALL
    USING (
        organization_id = app_current_org_id()
        AND (
            app_is_org_admin()
            OR EXISTS (
                SELECT 1
                FROM conversations c
                WHERE c.id = messages.conversation_id
                  AND c.organization_id = app_current_org_id()
                  AND c.user_id = app_current_user_id()
            )
        )
    )
    WITH CHECK (organization_id = app_current_org_id());

-- 8.5 Retrieval Logs, Verification Results, Audit Logs & Security Events
DROP POLICY IF EXISTS retrieval_logs_tenant_isolation ON retrieval_logs;
CREATE POLICY retrieval_logs_tenant_isolation ON retrieval_logs
    FOR ALL
    USING (
        organization_id = app_current_org_id()
        AND (app_is_org_admin() OR user_id = app_current_user_id())
    )
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS verification_results_tenant_isolation ON verification_results;
CREATE POLICY verification_results_tenant_isolation ON verification_results
    FOR ALL
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS audit_logs_tenant_select ON audit_logs;
CREATE POLICY audit_logs_tenant_select ON audit_logs
    FOR SELECT
    USING (organization_id = app_current_org_id() AND app_is_org_admin());

DROP POLICY IF EXISTS audit_logs_tenant_insert ON audit_logs;
CREATE POLICY audit_logs_tenant_insert ON audit_logs
    FOR INSERT
    WITH CHECK (organization_id = app_current_org_id());

DROP POLICY IF EXISTS security_events_tenant_select ON security_events;
CREATE POLICY security_events_tenant_select ON security_events
    FOR SELECT
    USING (organization_id = app_current_org_id() AND app_is_org_admin());

DROP POLICY IF EXISTS security_events_tenant_insert ON security_events;
CREATE POLICY security_events_tenant_insert ON security_events
    FOR INSERT
    WITH CHECK (organization_id IS NULL OR organization_id = app_current_org_id());

-- -----------------------------------------------------------------------------
-- 9. Scoped SECURITY DEFINER Helper for Pre-Auth Login Lookup
--    Allows authenticating a user by (org_slug, email) WITHOUT weakening RLS
--    or granting rag_app_user broad SELECT access across organizations/users.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION auth_lookup_user_by_org_email(
    p_org_slug VARCHAR,
    p_email VARCHAR
)
RETURNS TABLE (
    user_id UUID,
    organization_id UUID,
    role_id UUID,
    role_name VARCHAR,
    is_admin_role BOOLEAN,
    password_hash VARCHAR,
    full_name VARCHAR,
    department VARCHAR,
    user_is_active BOOLEAN,
    org_is_active BOOLEAN,
    token_version INTEGER
)
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    RETURN QUERY
    SELECT
        u.id,
        u.organization_id,
        u.role_id,
        r.name,
        r.is_admin_role,
        u.password_hash,
        u.full_name,
        u.department,
        u.is_active,
        o.is_active,
        u.token_version
    FROM users u
    JOIN organizations o ON o.id = u.organization_id
    JOIN roles r ON r.id = u.role_id
    WHERE o.slug = LOWER(TRIM(p_org_slug))
      AND LOWER(u.email) = LOWER(TRIM(p_email))
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE;

-- -----------------------------------------------------------------------------
-- 10. Least-Privilege Grants to rag_app_user
-- -----------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO rag_app_user;

-- Global permission catalog is read-only for the runtime role
GRANT SELECT ON permissions TO rag_app_user;

-- Standard tenant operational tables (RLS still enforces row boundaries)
GRANT SELECT, INSERT, UPDATE, DELETE ON
    organizations,
    roles,
    role_permissions,
    users,
    documents,
    document_access_policies,
    document_chunks,
    conversations,
    messages,
    retrieval_logs,
    verification_results
TO rag_app_user;

-- Append-only enforcement: rag_app_user CANNOT UPDATE or DELETE audit/security logs
GRANT SELECT, INSERT ON audit_logs, security_events TO rag_app_user;

GRANT EXECUTE ON FUNCTION
    app_current_org_id(),
    app_current_user_id(),
    app_current_role_ids(),
    app_is_org_admin(),
    auth_lookup_user_by_org_email(VARCHAR, VARCHAR)
TO rag_app_user;

-- -----------------------------------------------------------------------------
-- 11. Seed Global Permissions Catalog (Idempotent)
-- -----------------------------------------------------------------------------
INSERT INTO permissions (code, category, description) VALUES
    ('org:manage', 'organization', 'Update organization settings and thresholds'),
    ('user:read', 'users', 'View users in the organization'),
    ('user:manage', 'users', 'Create, update, deactivate users and assign roles'),
    ('role:read', 'roles', 'View roles and permission mappings'),
    ('role:manage', 'roles', 'Create custom roles and modify role permissions'),
    ('doc:read', 'documents', 'View and query authorized documents'),
    ('doc:upload', 'documents', 'Upload new documents and set access policies'),
    ('doc:update', 'documents', 'Update document metadata, policies, or content'),
    ('doc:delete', 'documents', 'Delete documents and their vector chunks'),
    ('chat:query', 'assistant', 'Ask questions to the AI knowledge assistant'),
    ('audit:read', 'governance', 'View audit logs and retrieval logs'),
    ('security:read', 'governance', 'View security events and anomaly alerts'),
    ('analytics:read', 'governance', 'View AI reliability and latency analytics')
ON CONFLICT (code) DO NOTHING;

COMMIT;
