BEGIN;

-- TABLE 1: User information

CREATE TABLE IF NOT EXISTS users (
    user_id BIGSERIAL PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(255) UNIQUE,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);


-- TABLE 2: Uploaded documents

CREATE TABLE IF NOT EXISTS documents (
    document_id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(user_id),
    title TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT,
    rag_document_id TEXT,
    total_vulnerabilities INTEGER DEFAULT 0
        CHECK (total_vulnerabilities >= 0),
    business_context JSONB,
    processing_status VARCHAR(30) DEFAULT 'pending',
    uploaded_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);


-- TABLE 3: Updated vulnerability details

CREATE TABLE IF NOT EXISTS vulnerabilities (
    vulnerability_id BIGSERIAL PRIMARY KEY,
    document_id BIGINT NOT NULL
        REFERENCES documents(document_id),

    index_number INTEGER NOT NULL
        CHECK (index_number > 0),

    title TEXT NOT NULL,
    cwe_id VARCHAR(50),
    cvss_score NUMERIC(3,1)
        CHECK (cvss_score BETWEEN 0 AND 10),

    owasp_top_10 TEXT,
    cve_ids JSONB DEFAULT '[]'::JSONB,
    description TEXT,
    steps_to_reproduce JSONB DEFAULT '[]'::JSONB,
    poc JSONB DEFAULT '{}'::JSONB,
    remediation JSONB DEFAULT '[]'::JSONB,
    reference_links JSONB DEFAULT '[]'::JSONB,

    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,

    UNIQUE (document_id, index_number)
);


-- TABLE 4: Prioritized vulnerability results

CREATE TABLE IF NOT EXISTS vulnerability_priorities (
    priority_id BIGSERIAL PRIMARY KEY,

    vulnerability_id BIGINT NOT NULL UNIQUE
        REFERENCES vulnerabilities(vulnerability_id),

    risk_score NUMERIC(5,2)
        CHECK (risk_score BETWEEN 0 AND 100),

    risk_level VARCHAR(20)
        CHECK (risk_level IN
        ('Critical', 'High', 'Medium', 'Low')),

    priority_rank INTEGER
        CHECK (priority_rank > 0),

    risk_justification TEXT,
    remediation_urgency TEXT,

    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

COMMIT;

-- Day 3: Risk prioritization schema update

ALTER TABLE vulnerability_priorities
DROP CONSTRAINT IF EXISTS
    vulnerability_priorities_risk_level_check;

ALTER TABLE vulnerability_priorities
ADD CONSTRAINT vulnerability_priorities_risk_level_check
CHECK (
    risk_level IN (
        'Critical',
        'High',
        'Medium',
        'Low',
        'Informational',
        'Unassessed'
    )
);

ALTER TABLE vulnerability_priorities
ADD COLUMN IF NOT EXISTS scoring_factors JSONB;