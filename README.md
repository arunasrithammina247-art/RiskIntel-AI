
# RiskIntel AI

## Risk Prioritization and Configuration Advisor

### Tech Bharat AI - Internship Proof of Concept

## 1. Project Overview

RiskIntel AI is an AI-assisted vulnerability risk
prioritization system designed to analyze VAPT reports,
validate security findings using external references,
and generate prioritized remediation recommendations.

The current POC focuses on vulnerability risk
prioritization.

## 2. Project Objectives

- Automate vulnerability report processing.
- Extract structured vulnerability information.
- Identify and validate CWE and CVE classifications.
- Enrich vulnerabilities using external security references.
- Assess technical and optional business impact.
- Calculate normalized risk scores.
- Generate prioritized remediation recommendations.
- Provide interactive dashboards and downloadable reports.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Streamlit | User interface |
| RAG-Anything | Multimodal document processing |
| MinerU | Integrated PDF parsing |
| Gemma 4 Instruct | AI generation and assessment |
| Nomic Embeddings | Vector embeddings |
| Qdrant | Vector database |
| Neo4j | Knowledge graph |
| PostgreSQL | Structured data storage |
| SearXNG | External security research |
| LM Studio | Local AI model hosting |
| Docker | Database and search services |
| uv | Python environment management |
| ReportLab | PDF report generation |

## 4. System Architecture

    VAPT PDF Upload
           |
    RAG-Anything
           |
    Document Parsing and Chunking
           |
    Qdrant + Neo4j
           |
    Gemma Vulnerability Extraction
           |
    JSON Validation
           |
    Vulnerability Summary Generation
           |
    Manual Search Query Approval
           |
    SearXNG External Research
           |
    Gemma Validation and Enrichment
           |
    PostgreSQL
           |
    Final AI Risk Assessment
           |
    Python Risk Scoring and Ranking
           |
    Streamlit Dashboard
           |
    JSON and PDF Reports

## 5. Vulnerability Extraction Schema

The extraction module collects:

- Vulnerability title
- Index number
- CWE ID
- CVSS score
- OWASP Top 10 classification
- CVE IDs
- Description
- Steps to reproduce
- Proof-of-concept screenshot references
- Remediation recommendations

External reference links are added during enrichment.

## 6. Database Architecture

### PostgreSQL

Stores structured application data.

Tables:

- users
- documents
- vulnerabilities
- vulnerability_priorities

### Neo4j

Stores entities and relationships associated with
security findings and document content.

### Qdrant

Stores vector embeddings for document chunks,
entities and relationships.

## 7. Risk Prioritization

Gemma assesses enriched vulnerabilities using
technical evidence and optional business context.

Python calculates normalized risk scores and
assigns remediation priority rankings.

Risk categories:

- Critical
- High
- Medium
- Low
- Informational
- Unassessed

The scoring methodology is proposed for the POC
and requires security analyst verification.

## 8. Dashboard Features

- Executive Overview
- Report Analysis
- Vulnerability Explorer
- Remediation Priorities
- Knowledge Graph access
- Report Downloads
- Optional Business Context
- Processing Logs
- Manual External Search Approval

## 9. Project Structure

    Risk_Prioritization_V2/
    |
    |-- app.py
    |-- README.md
    |-- pyproject.toml
    |-- .env
    |-- .gitignore
    |
    |-- config/
    |-- database/
    |-- data/
    |-- logs/
    |-- outputs/
    |-- prompts/
    |-- scripts/
    |-- tests/
    |-- .streamlit/

## 10. Running the Application

### Prerequisites

Start Docker Desktop and the configured services:

- PostgreSQL
- Neo4j
- Qdrant
- SearXNG

Start LM Studio with the configured Gemma and
Nomic embedding models.

### Launch Streamlit

    uv run --no-sync streamlit run app.py --server.address 127.0.0.1

Open:

    http://127.0.0.1:8501

### Command-Line Pipeline

    uv run --no-sync python scripts/run_pipeline.py --pdf data/uploads/sample.pdf

The command-line pipeline supports optional
business context.

## 11. Security and Privacy

- Local AI model execution.
- Manual approval before external vulnerability searches.
- Confidential information must not be sent to search engines.
- Environment variables are used for credentials.
- No automatic exploit execution.
- Human verification of AI-generated recommendations.
- Uploaded reports must be handled by authorized users.

## 12. Initial POC Results

The initial sample report was successfully processed
through the individual backend stages.

- Vulnerabilities extracted: 19
- Vulnerabilities enriched: 19
- Vulnerabilities prioritized: 19
- JSON report generated
- PDF report generated

The integrated browser-based workflow is currently
under end-to-end testing.

## 13. Current Limitations

- Slow first-time processing using local hardware.
- Multiple sequential AI model requests.
- Repeated processing of uploaded reports.
- Report-specific graph and vector workspace isolation
  requires correction and testing.
- Generalization across different VAPT report formats
  requires further validation.
- Manual refresh of processing logs.
- Large reports may encounter model context limitations.
- AI-generated classifications and graph relationships
  require analyst verification.

## 14. Planned Improvements

- SHA-256 document fingerprinting.
- Validated result caching.
- Stage-wise checkpoint recovery.
- Report-specific workspace isolation.
- AI prompt and inference optimization.
- Automatic processing progress updates.
- Performance benchmarking.
- Testing with multiple VAPT report formats.

## 15. Project Status

Core backend: Demonstrated on the sample report.

Frontend: Implemented.

Integrated pipeline: Under end-to-end testing.

Performance optimization: Pending.

Production readiness: Not yet established.

## 16. Disclaimer

This application is an AI-assisted cybersecurity
decision-support proof of concept.

All findings, classifications, risk scores and
remediation recommendations require review by
a qualified security analyst.
