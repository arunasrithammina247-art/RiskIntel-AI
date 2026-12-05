BEGIN;

-- Insert sample user
INSERT INTO users (username, email)
VALUES ('demo_user', 'demo@example.com');

-- Insert sample document
INSERT INTO documents (
    user_id,
    title,
    file_name,
    total_vulnerabilities
)
VALUES (
    (SELECT user_id FROM users
     WHERE username = 'demo_user'),
    'Sample Vulnerability Report',
    'sample.pdf',
    1
);

-- Insert sample vulnerability
INSERT INTO vulnerabilities (
    document_id,
    index_number,
    title,
    cwe_id,
    cvss_score,
    owasp_top_10,
    description
)
VALUES (
    (SELECT document_id FROM documents
     WHERE title = 'Sample Vulnerability Report'),
    1,
    'SQL Injection',
    'CWE-89',
    9.8,
    'Injection',
    'Sample vulnerability for database testing'
);

-- Insert sample priority
INSERT INTO vulnerability_priorities (
    vulnerability_id,
    risk_score,
    risk_level,
    priority_rank
)
VALUES (
    (SELECT vulnerability_id FROM vulnerabilities
     WHERE title = 'SQL Injection'),
    95,
    'Critical',
    1
);

-- Retrieve linked information
SELECT
    u.username,
    d.title AS document_title,
    v.title AS vulnerability,
    v.cwe_id,
    v.cvss_score,
    p.risk_score,
    p.risk_level,
    p.priority_rank
FROM users u
JOIN documents d
    ON u.user_id = d.user_id
JOIN vulnerabilities v
    ON d.document_id = v.document_id
JOIN vulnerability_priorities p
    ON v.vulnerability_id = p.vulnerability_id;

ROLLBACK;