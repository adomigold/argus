Copy

-- =====================================================================
-- ARGUS PLATFORM - PostgreSQL Schema
-- Version: 1.0.0
-- =====================================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE EXTENSION IF NOT EXISTS "vector";
-- pgvector for embeddings
CREATE EXTENSION IF NOT EXISTS "pg_trgm";
-- trigram for fuzzy search

-- -------------------------------------------
-- TENANTS (Multi-tenancy)
-- -------------------------------------------
CREATE TABLE tenants (
    tenant_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    name VARCHAR(255) NOT NULL UNIQUE,
    slug VARCHAR(255) NOT NULL UNIQUE,
    is_active BOOLEAN DEFAULT TRUE,
    plan VARCHAR(50) NOT NULL DEFAULT 'enterprise',
    max_users INTEGER NOT NULL DEFAULT 50,
    settings JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

-- -------------------------------------------
-- USERS & AUTH
-- -------------------------------------------


CREATE TABLE users (
    user_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL UNIQUE,
    username VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255),
    role VARCHAR(50) NOT NULL DEFAULT 'analyst', -- admin, analyst, viewer, api_user
    permissions JSONB NOT NULL DEFAULT '[]'::JSONB, -- e.g. ["read:datasets", "write:queries"]
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret VARCHAR(255),
    last_login TIMESTAMPTZ,
    login_count INTEGER NOT NULL DEFAULT 0,
    api_key_hash VARCHAR(255) UNIQUE, -- hashed API key for machine access
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()

    UNIQUE (tenant_id, email),
    UNIQUE (tenant_id, username)
);

CREATE TABLE refresh_tokens (
    token_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    user_id UUID NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    device_info JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

-- -------------------------------------------
-- ENTITIES
-- -------------------------------------------
CREATE TABLE entities (
    entity_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id) ON DELETE CASCADE,
    entity_type VARCHAR(50) NOT NULL,
    label VARCHAR(255) NOT NULL,
    aliases JSONB NOT NULL DEFAULT '[]'::JSONB,
    confidence FLOAT NOT NULL DEFAULT 0.5 CHECK (confidence BETWEEN 0 AND 1),
    risk_level VARCHAR(20) NOT NULL DEFAULT 'unknown', -- low, medium, high
    risk_score FLOAT NOT NULL DEFAULT 0.0 CHECK (risk_score BETWEEN 0 AND 100),
    tags JSONB NOT NULL DEFAULT '[]'::JSONB,
    properties JSONB NOT NULL DEFAULT '{}', -- type-specific fields
    classification VARCHAR(20) NOT NULL DEFAULT 'public',
    is_suppressed BOOLEAN NOT NULL DEFAULT FALSE,
    source_count INTEGER NOT NULL DEFAULT 0,
    embedding vector(1536), -- semantic embedding
    fingerprint VARCHAR(255), -- dedup hash
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

CREATE INDEX idx_entities_tenant ON entities (tenant_id);

CREATE INDEX idx_entities_type ON entities (entity_type);

CREATE INDEX idx_entities_label ON entities USING gin (
    to_tsvector ('english', label)
);

CREATE INDEX idx_entities_tags ON entities USING gin (tags);

CREATE INDEX idx_entities_fingerprint ON entities (fingerprint);

CREATE INDEX idx_entities_risk ON entities (risk_score DESC);

CREATE INDEX idx_entities_label_trgm ON entities USING gin (label gin_trgm_ops);

CREATE INDEX idx_entities_embedding ON entities USING ivfflat (embedding vector_cosine_ops)
WITH (lists = 100);

-- -------------------------------------------
-- DATA SOURCES
-- -------------------------------------------
CREATE TABLE data_sources (
    source_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    entity_id UUID NOT NULL REFERENCES entities (entity_id) ON DELETE CASCADE,
    source_type VARCHAR(50) NOT NULL,
    source_name VARCHAR(255) NOT NULL,
    source_url TEXT,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    confidence FLOAT NOT NULL DEFAULT 0.8,
    raw_data_ref VARCHAR(500), -- S3 KEY
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB NOT NULL DEFAULT '{}',
);

CREATE INDEX idx_data_sources_entity ON data_sources (entity_id);

CREATE INDEX idx_data_sources_type ON data_sources (source_type);

-- -------------------------------------------
-- GRAPH EDGES (mirrored from Neo4j for queries)
-- -------------------------------------------
CREATE TABLE graph_edges (
    edge_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id) ON DELETE CASCADE,
    source_entity_id UUID NOT NULL REFERENCES entities (entity_id) ON DELETE CASCADE,
    target_entity_id UUID NOT NULL REFERENCES entities (entity_id) ON DELETE CASCADE,
    relationship_type VARCHAR(50) NOT NULL,
    confidence FLOAT NOT NULL DEFAULT 0.5,
    weight FLOAT NOT NULL DEFAULT 0.5,
    valid_from TIMESTAMPTZ,
    valid_until TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    properties JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

CREATE INDEX idx_edges_source ON graph_edges (source_entity_id);

CREATE INDEX idx_edges_target ON graph_edges (target_entity_id);

CREATE INDEX idx_edges_type ON graph_edges (relationship_type);

CREATE INDEX idx_edges_tenant ON graph_edges (tenant_id);

-- -------------------------------------------
-- RAW INGESTION RECORDS
-- -------------------------------------------
CREATE TABLE raw_records (
    record_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID REFERENCES tenants (tenant_id),
    source_type VARCHAR(50) NOT NULL,
    source_name VARCHAR(255) NOT NULL,
    source_url TEXT,
    content_type VARCHAR(100) NOT NULL DEFAULT 'text/plain',
    raw_content TEXT,
    s3_key VARCHAR(500),
    language VARCHAR(10),
    processing_status VARCHAR(20) NOT NULL DEFAULT 'pending', -- pending, processing, done, failed
    processing_attempts INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    processed_at TIMESTAMPTZ,
    entity_ids JSON NOT NULL DEFAULT '[]'::JSON
);

CREATE INDEX idx_raw_records_status ON raw_records (processing_status);

CREATE INDEX idx_raw_records_source ON raw_records (source_type);

-- -------------------------------------------
-- INVESTIGATION CASES
-- -------------------------------------------
CREATE TABLE investigation_cases (
    case_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    title VARCHAR(500) NOT NULL,
    description TEXT,
    status VARCHAR(30) NOT NULL DEFAULT 'open', -- open, closed, in_progress
    priority VARCHAR(20) NOT NULL DEFAULT 'medium', -- low, medium, high
    assigned_to UUID REFERENCES users (user_id),
    created_by UUID NOT NULL REFERENCES users (user_id),
    tags JSONB NOT NULL DEFAULT '[]'::JSONB,
    closed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

CREATE TABLE case_entities (
    case_id UUID NOT NULL REFERENCES investigation_cases (case_id) ON DELETE CASCADE,
    entity_id UUID NOT NULL REFERENCES entities (entity_id) ON DELETE CASCADE,
    added_by UUID NOT NULL REFERENCES users (user_id),
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    notes TEXT,
    PRIMARY KEY (case_id, entity_id)
);

CREATE TABLE investigation_notes (
    note_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    case_id UUID NOT NULL REFERENCES investigation_cases (case_id) ON DELETE CASCADE,
    author_id UUID NOT NULL REFERENCES users (user_id),
    content TEXT NOT NULL,
    is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

CREATE TABLE evidence_items (
    evidence_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    case_id UUID NOT NULL REFERENCES investigation_cases (case_id) ON DELETE CASCADE,
    entity_id UUID REFERENCES entities (entity_id),
    title VARCHAR(500) NOT NULL,
    description TEXT,
    evidence_type VARCHAR(50) NOT NULL, -- document, screenshot, log, etc.
    url TEXT,
    s3_key VARCHAR(500),
    collected_by UUID NOT NULL REFERENCES users (user_id),
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
);

-- -------------------------------------------
-- WATCHLISTS & ALERTS
-- -------------------------------------------
CREATE TABLE watchlists (
    watchlist_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    owner_id UUID NOT NULL REFERENCES users (user_id),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
);

CREATE TABLE watchlist_items (
    item_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    watchlist_id UUID NOT NULL REFERENCES watchlists (watchlist_id) ON DELETE CASCADE,
    watch_type VARCHAR(50) NOT NULL, -- entity, keyword, pattern
    watch_value VARCHAR(255) NOT NULL,
    entity_id UUID REFERENCES entities (entity_id),
    alert_on JSONB NOT NULL DEFAULT '["new_connection", "mention", "change"]'::JSONB, -- conditions to trigger alert
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

CREATE TABLE alerts (
    alert_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    watchlist_item_id UUID REFERENCES watchlist_items (item_id),
    owner_id UUID NOT NULL REFERENCES users (user_id),
    alert_type VARCHAR(50) NOT NULL, -- new_connection, mention, change, etc.
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL DEFAULT 'medium', -- low, medium, high
    entity_ids JSONB NOT NULL DEFAULT '[]'::JSONB,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    is_dismissed BOOLEAN NOT NULL DEFAULT FALSE,
    data JSONB NOT NULL DEFAULT '{}', -- additional context for the alert
    triggered_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
);

CREATE INDEX idx_alerts_owner ON alerts (owner_id);

CREATE INDEX idx_alerts_unread ON alerts (owner_id, is_read)
WHERE
    NOT is_read;

-- -------------------------------------------
-- AUDIT LOGS
-- -------------------------------------------

CREATE TABLE audit_logs (
    log_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    user_id UUID REFERENCES users (user_id),
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(100) NOT NULL,
    resource_id VARCHAR(255),
    ip_address INET,
    user_agent TEXT,
    request_data JSONB,
    response_code INTEGER,
    duration_ms INTEGER,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW ()
);

CREATE INDEX idx_audit_tenant ON audit_logs (tenant_id, timestamp DESC);

CREATE INDEX idx_audit_user ON audit_logs (user_id, timestamp DESC);

CREATE INDEX idx_audit_action ON audit_logs (action, timestamp DESC);

-- Prevent updates/deletes to audit logs
CREATE RULE audit_no_updates AS ON UPDATE TO audit_logs DO INSTEAD NOTHING;

CREATE RULE audit_no_deletes AS ON DELETE TO audit_logs DO INSTEAD NOTHING;

-- -------------------------------------------
-- SUPPRESSION LIST (GDPR)
-- -------------------------------------------
CREATE TABLE suppression_list (
    suppression_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    value_hash VARCHAR(255) NOT NULL UNIQUE, -- hashed email/identifier
    suppression_type VARCHAR(50) NOT NULL, -- email, ip, etc.
    reason VARCHAR(255),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
    expires_at TIMESTAMPTZ
);

-- -------------------------------------------
-- SCHEDULED JOBS
-- -------------------------------------------
CREATE TABLE scheduled_jobs (
    job_id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    tenant_id UUID NOT NULL REFERENCES tenants (tenant_id),
    job_type VARCHAR(100) NOT NULL, -- data_ingestion, embedding_update, etc.
    config JSONB NOT NULL DEFAULT '{}',
    schedule VARCHAR(100) NOT NULL, -- cron expression or interval
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_run TIMESTAMPTZ,
    next_run TIMESTAMPTZ,
    last_status VARCHAR(20), -- success, failed, etc. 
    run_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW (),
)

-- -------------------------------------------
-- FUNCTIONS & TRIGGERS
-- -------------------------------------------

-- Auto-update updated_at
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_entities_updated BEFORE UPDATE ON entities
FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER trg_users_updated BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER trg_cases_updated BEFORE UPDATE ON investigation_cases
FOR EACH ROW EXECUTE FUNCTION update_updated_at();