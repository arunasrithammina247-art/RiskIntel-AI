
# Database Architecture

## RiskIntel AI - Tech Bharat AI POC

## 1. PostgreSQL

PostgreSQL stores structured application data,
vulnerability information and final risk rankings.

Database name: risk_prioritization
Port: 5433

## 2. Database Tables

### users

Purpose:
Stores application user information.

Primary Key:
- user_id

### documents

Purpose:
Stores uploaded report information and processing status.

Key fields:
- document_id
- user_id
- title
- file_name
- file_path
- rag_document_id
- total_vulnerabilities
- business_context
- processing_status

### vulnerabilities

Purpose:
Stores structured and enriched vulnerability information.

Key fields:
- vulnerability_id
- document_id
- index_number
- title
- cwe_id
- cvss_score
- owasp_top_10
- cve_ids
- description
- reference_links

### vulnerability_priorities

Purpose:
Stores final risk assessment and remediation rankings.

Key fields:
- priority_id
- vulnerability_id
- risk_score
- risk_level
- priority_rank
- risk_justification
- remediation_urgency
- scoring_factors
- created_at

## 3. Entity Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ DOCUMENTS : uploads
    DOCUMENTS ||--o{ VULNERABILITIES : contains
    VULNERABILITIES ||--o| VULNERABILITY_PRIORITIES : receives
```

## 4. Neo4j

Purpose:
Store knowledge graph entities and relationships.

Examples:
- Vulnerabilities
- Authentication mechanisms
- Security weaknesses
- Application components
- Security concepts

HTTP port: 7474
Bolt port: 7687

## 5. Qdrant

Purpose:
Store vector embeddings generated using the
Nomic embedding model.

Vector dimensions: 768
Port: 6333

## 6. Data Integrity

- Primary and foreign key relationships.
- Unique vulnerability priority records.
- Risk score validation between 0 and 100.
- Structured JSON validation.
- Vulnerability count verification.
- Duplicate index validation.

## 7. Security

- Credentials stored in environment variables.
- Local database services.
- Confidential report handling.
- Manual approval of external search queries.

## 8. Known Limitations

Report-specific isolation in Neo4j and Qdrant
requires correction and further testing.

The current POC uses a demonstration user.
Production authentication and authorization
are outside the current implementation scope.

This document summarizes the database design.
The actual PostgreSQL schema remains the
authoritative source for table definitions.
