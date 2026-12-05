
import os

from pathlib import Path
from dotenv import load_dotenv

import psycopg

from psycopg.types.json import Jsonb


ROOT = Path(__file__).resolve().parents[1]

load_dotenv(
    ROOT / ".env",
    override=False,
    interpolate=False
)


# STEP 1: PostgreSQL connection

def get_connection():

    return psycopg.connect(
        host=os.environ["POSTGRES_HOST"],
        port=int(os.environ["POSTGRES_PORT"]),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=10
    )


# STEP 2: Register demo user

def register_user(username="demo_user"):

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                INSERT INTO users (username)
                VALUES (%s)

                ON CONFLICT (username)
                DO UPDATE SET
                    username = EXCLUDED.username

                RETURNING user_id
            """, (username,))

            user_id = cur.fetchone()[0]

    return user_id


# STEP 3: Register uploaded document

def register_document(
    user_id,
    file_path,
    title,
    total_vulnerabilities,
    business_context=None,
    rag_document_id=None
):

    file_path = Path(file_path).resolve()

    if not file_path.is_file():
        raise FileNotFoundError(file_path)

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                INSERT INTO documents (
                    user_id,
                    title,
                    file_name,
                    file_path,
                    rag_document_id,
                    total_vulnerabilities,
                    business_context,
                    processing_status
                )

                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s
                )

                RETURNING document_id

            """, (
                user_id,
                title,
                file_path.name,
                str(file_path),
                rag_document_id,
                total_vulnerabilities,
                Jsonb(business_context)
                if business_context is not None
                else None,
                "enrichment_in_progress"
            ))

            document_id = cur.fetchone()[0]

    return document_id


# STEP 4: Store enriched vulnerability

def save_vulnerability(
    document_id,
    vulnerability
):

    index_number = int(
        vulnerability["index_number"]
    )

    if index_number <= 0:
        raise ValueError(
            "Invalid vulnerability index"
        )

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                INSERT INTO vulnerabilities (
                    document_id,
                    index_number,
                    title,
                    cwe_id,
                    cvss_score,
                    owasp_top_10,
                    cve_ids,
                    description,
                    steps_to_reproduce,
                    poc,
                    remediation,
                    reference_links
                )

                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s
                )

                ON CONFLICT (
                    document_id,
                    index_number
                )

                DO UPDATE SET

                    title = EXCLUDED.title,
                    cwe_id = EXCLUDED.cwe_id,
                    cvss_score = EXCLUDED.cvss_score,
                    owasp_top_10 = EXCLUDED.owasp_top_10,
                    cve_ids = EXCLUDED.cve_ids,
                    description = EXCLUDED.description,
                    steps_to_reproduce =
                        EXCLUDED.steps_to_reproduce,
                    poc = EXCLUDED.poc,
                    remediation = EXCLUDED.remediation,
                    reference_links =
                        EXCLUDED.reference_links,
                    updated_at = CURRENT_TIMESTAMP

                RETURNING vulnerability_id

            """, (
                document_id,
                index_number,
                vulnerability["title"],
                vulnerability.get("cwe_id"),
                vulnerability.get("cvss_score"),
                vulnerability.get("owasp_top_10"),
                Jsonb(vulnerability.get("cve_ids", [])),
                vulnerability.get("description"),
                Jsonb(vulnerability.get(
                    "steps_to_reproduce", []
                )),
                Jsonb(vulnerability.get("poc", {})),
                Jsonb(vulnerability.get(
                    "remediation", []
                )),
                Jsonb(vulnerability.get(
                    "reference_links", []
                ))
            ))

            vulnerability_id = cur.fetchone()[0]

    return vulnerability_id


# STEP 5: Update document status

def update_document_status(
    document_id,
    status
):

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                UPDATE documents

                SET processing_status = %s

                WHERE document_id = %s

            """, (
                status,
                document_id
            ))

            if cur.rowcount != 1:
                raise ValueError("Document not found")


# STEP 6: Count stored vulnerabilities

def count_vulnerabilities(document_id):

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                SELECT COUNT(*)

                FROM vulnerabilities

                WHERE document_id = %s

            """, (document_id,))

            count = cur.fetchone()[0]

    return count


# STEP 7: Test connection only

if __name__ == "__main__":

    print("Testing PostgreSQL storage...")

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute(
                "SELECT current_database()"
            )

            print(
                "Database:",
                cur.fetchone()[0]
            )

    print("[PASS] PostgreSQL storage connection")
