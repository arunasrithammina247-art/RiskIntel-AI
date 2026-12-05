
# System Architecture

## Risk Prioritization and Configuration Advisor

Tech Bharat AI - Internship POC

## 1. Architecture Overview

The system follows a modular AI-assisted architecture
for vulnerability extraction, enrichment, validation
and risk prioritization.

The current implementation focuses exclusively on
vulnerability risk prioritization.

## 2. Architecture Diagram

```mermaid
flowchart TD

    A[Streamlit User Interface] --> B[PDF Upload]
    A --> C[Optional Business Context]

    B --> D[Python Pipeline Controller]

    D --> E[RAG-Anything]

    E --> F[Integrated MinerU Parsing]
    F --> G[Document Chunks and Multimedia Content]

    G --> H[Nomic Embeddings]
    H --> I[(Qdrant Vector Database)]

    G --> J[Gemma 4 Entity and Relationship Extraction]
    J --> K[(Neo4j Knowledge Graph)]

    G --> L[Gemma 4 Vulnerability Extraction]

    L --> M[Structured JSON Validation]

    M --> N[Python Vulnerability Loop]

    N --> O[Gemma Technical Summary]

    O --> P{Manual Search Approval}

    P -->|Approved| Q[SearXNG Research]
    P -->|Rejected| R[Mark Enrichment Incomplete]

    Q --> S[Gemma Validation and Enrichment]

    S --> T[(PostgreSQL Vulnerabilities)]

    T --> U{All Findings Enriched}

    U -->|No| N
    U -->|Yes| V[Final Gemma Risk Assessment]

    C --> V

    V --> W[Python Risk Scoring]

    W --> X[Normalization and Ranking]

    X --> Y[(PostgreSQL Priorities)]

    Y --> Z[Streamlit Dashboard]

    Z --> AA[PDF Report]
    Z --> AB[JSON Report]
```

## 3. Presentation Layer

Technology: Streamlit

Responsibilities:

- PDF upload
- Optional business context
- Analysis initiation
- Processing logs
- Manual external search approval
- Vulnerability exploration
- Risk ranking visualization
- Report downloads

## 4. Application Layer

Technology: Python

Responsibilities:

- Pipeline orchestration
- Document processing
- JSON validation
- Vulnerability iteration
- Error handling
- Database communication
- Risk score calculation
- Normalization and ranking
- Report generation

## 5. Document Processing Layer

Technology: RAG-Anything with integrated MinerU

Responsibilities:

- PDF parsing
- Text extraction
- Table processing
- Image processing
- Document chunking
- Multimodal content processing
- Entity and relationship extraction

## 6. AI Layer

Generative Model:

Gemma 4 E4B Instruct

Embedding Model:

Nomic Embed Text v1.5

Model Hosting:

LM Studio

Gemma responsibilities:

1. Entity and relationship extraction.
2. Vulnerability count and structured extraction.
3. Technical summary generation.
4. Preliminary CWE and CVE identification.
5. Search query generation.
6. Vulnerability validation and enrichment.
7. Final risk assessment.

Python performs numerical scoring and ranking.

## 7. External Research Layer

Technology: SearXNG

The generated technical search query is reviewed
before being submitted externally.

Search results contain relevant text and reference
links for AI-assisted vulnerability validation.

Confidential information must not be included
in approved external search queries.

## 8. Data Storage Layer

### Qdrant

Stores vector embeddings associated with document
chunks, entities and relationships.

### Neo4j

Stores entities and relationships represented
through a knowledge graph.

### PostgreSQL

Stores structured application records.

Database relationship:

```mermaid
erDiagram

    USERS ||--o{ DOCUMENTS : uploads

    DOCUMENTS ||--o{ VULNERABILITIES : contains

    VULNERABILITIES ||--o| VULNERABILITY_PRIORITIES : receives
```

## 9. Processing Workflow

Stage 1: Upload the VAPT report.

Stage 2: Parse and process the document.

Stage 3: Extract and validate vulnerability records.

Stage 4: Generate technical summaries.

Stage 5: Obtain manual search approval.

Stage 6: Retrieve external security references.

Stage 7: Validate and enrich each vulnerability.

Stage 8: Store enriched findings in PostgreSQL.

Stage 9: Perform final AI assessment using all
enriched vulnerabilities and optional business context.

Stage 10: Calculate normalized risk scores.

Stage 11: Store and display remediation rankings.

Stage 12: Generate JSON and PDF reports.

## 10. Local Service Configuration

| Service | Port |
|---|---|
| LM Studio | 1234 |
| PostgreSQL | 5433 |
| Qdrant | 6333 |
| Neo4j HTTP | 7474 |
| Neo4j Bolt | 7687 |
| SearXNG | 8080 |
| Streamlit | 8501 |

## 11. Security Controls

- Local model execution.
- Manual external search approval.
- Environment-based credential configuration.
- Structured JSON validation.
- Preservation of original report evidence.
- Human verification of AI assessments.
- No automatic exploit execution.

## 12. Known Technical Limitations

- Slow first-time document processing.
- Gemma inference engine instability observed
  during multimodal processing.
- Multiple sequential AI requests.
- Repeated PDF processing.
- Report-specific graph and vector workspace
  isolation requires correction.
- Different report formats require further testing.
- Incomplete graph relationships may result from
  model output formatting errors.
- Automatic checkpoint recovery is not complete.

## 13. Planned Performance Improvements

- SHA-256 document fingerprinting.
- Validated document and result caching.
- Stage-wise processing checkpoints.
- Report-specific workspace isolation.
- Local model stability optimization.
- Prompt and inference optimization.
- Automatic progress monitoring.
- Processing time benchmarking.

## 14. Implementation Status

Individual backend stages have been successfully
demonstrated using a sample report containing
19 vulnerabilities.

The integrated browser-based pipeline is currently
under end-to-end testing.

This architecture describes the intended POC
workflow. Production readiness is not established.
