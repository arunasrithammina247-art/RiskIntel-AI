
import os
import sys
import json
import time

from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


ROOT = Path(__file__).resolve().parents[1]
from pipeline_config import OUTPUTS

sys.path.insert(0, str(ROOT))

load_dotenv(
    ROOT / ".env",
    override=False,
    interpolate=False
)

from prompts.prioritization_prompt import (
    PRIORITIZATION_SYSTEM_PROMPT
)

from postgres_storage import (
    get_connection,
    update_document_status
)

from risk_scoring import calculate_priorities


client = OpenAI(
    base_url=os.environ["LLM_BASE_URL"],
    api_key=os.environ["LLM_API_KEY"],
    timeout=900,
    max_retries=0
)


# STEP 1: Get current document ID

def get_document_id():

    progress_file = (
        OUTPUTS / "enrichment_progress.json"
    )

    if not progress_file.exists():
        raise FileNotFoundError(
            "Enrichment progress file not found"
        )

    data = json.loads(
        progress_file.read_text(
            encoding="utf-8"
        )
    )

    if data.get("failed_records"):
        raise ValueError(
            "Enrichment is incomplete"
        )

    if data.get("enriched_count") != data.get(
        "total_vulnerabilities"
    ):
        raise ValueError(
            "Enrichment count mismatch"
        )

    if data.get("document_id") is not None:

        return int(data["document_id"])

    raise ValueError(
        "Document ID missing from progress file"
    )


# STEP 2: Retrieve PostgreSQL records

def load_document(document_id):

    with get_connection() as conn:

        with conn.cursor(
            row_factory=dict_row
        ) as cur:

            cur.execute("""
                SELECT
                    document_id,
                    title,
                    total_vulnerabilities,
                    business_context,
                    processing_status
                FROM documents
                WHERE document_id = %s
            """, (document_id,))

            document = cur.fetchone()

            if document is None:

                raise ValueError(
                    "Document not found"
                )

            if document["processing_status"] not in (
                "enrichment_completed",
                "prioritization_completed"
            ):

                raise ValueError(
                    "Document enrichment is incomplete"
                )

            cur.execute("""
                SELECT
                    vulnerability_id,
                    index_number,
                    title,
                    cwe_id,
                    cvss_score,
                    owasp_top_10,
                    cve_ids,
                    description,
                    reference_links
                FROM vulnerabilities
                WHERE document_id = %s
                ORDER BY index_number
            """, (document_id,))

            vulnerabilities = cur.fetchall()

    if not vulnerabilities:

        raise ValueError(
            "No vulnerabilities found"
        )

    if len(vulnerabilities) != document[
        "total_vulnerabilities"
    ]:

        raise ValueError(
            "Database vulnerability count mismatch"
        )

    return document, vulnerabilities


# STEP 3: Prepare all vulnerabilities together

def prepare_input(
    vulnerabilities,
    business_context
):

    records = []

    for item in vulnerabilities:

        cvss = item["cvss_score"]

        records.append({

            "index_number": str(
                item["index_number"]
            ).zfill(3),

            "title": item["title"],

            "cwe_id": item["cwe_id"],

            "cvss_score": (
                float(cvss)
                if cvss is not None
                else None
            ),

            "owasp_top_10":
                item["owasp_top_10"],

            "cve_ids":
                item["cve_ids"],

            "description":
                item["description"],

            "reference_links":
                item["reference_links"]

        })

    return {

        "total_vulnerabilities":
            len(records),

        "business_context":
            business_context,

        "vulnerabilities":
            records

    }


# STEP 4: Final Gemma assessment

def assess_vulnerabilities(input_data):

    print(
        "Sending all vulnerabilities "
        "to Gemma 4...",
        flush=True
    )

    start = time.perf_counter()
    response = client.chat.completions.create(

        model=os.environ["LLM_MODEL"],

        messages=[
            {
                "role": "system",
                "content":
                    PRIORITIZATION_SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": json.dumps(
                    input_data,
                    ensure_ascii=False
                )
            }
        ],

        temperature=0.1,

        max_tokens=6000

    , extra_body={"reasoning_effort": "none"})

    usage = response.usage
    print(f"[PERFORMANCE] Priority AI: {time.perf_counter()-start:.2f}s | "
          f"prompt tokens={getattr(usage, 'prompt_tokens', None)} | "
          f"completion tokens={getattr(usage, 'completion_tokens', None)} | "
          f"reasoning tokens={getattr(getattr(usage, 'completion_tokens_details', None), 'reasoning_tokens', None)}", flush=True)
    choice = response.choices[0]

    if choice.finish_reason == "length":

        raise ValueError(
            "Gemma output exceeded token limit"
        )

    result = choice.message.content

    if not result:

        raise ValueError(
            "Empty Gemma response"
        )

    result = result.strip()

    if result.startswith("```json"):

        result = result[7:].strip()

    elif result.startswith("```"):

        result = result[3:].strip()

    if result.endswith("```"):

        result = result[:-3].strip()

    # Preserve raw response for debugging

    (OUTPUTS / "raw_prioritization.txt").write_text(
        result,
        encoding="utf-8"
    )

    data = json.loads(result)

    if not isinstance(data, dict):

        raise ValueError(
            "Invalid prioritization response"
        )

    return data


# STEP 5: Validate model assessment

def validate_assessment(
    assessment,
    vulnerabilities
):

    priorities = assessment.get("priorities")

    if not isinstance(priorities, list):

        raise ValueError(
            "Missing priorities list"
        )

    expected = {

        int(item["index_number"]):
            item["title"]

        for item in vulnerabilities

    }

    if assessment.get(
        "total_vulnerabilities"
    ) != len(expected):

        raise ValueError(
            "Model vulnerability count mismatch"
        )

    if len(priorities) != len(expected):

        raise ValueError(
            "Incomplete model assessment"
        )

    seen = set()

    for item in priorities:

        index = int(
            item["index_number"]
        )

        if index not in expected:

            raise ValueError(
                f"Unknown finding: {index}"
            )

        if index in seen:

            raise ValueError(
                f"Duplicate finding: {index}"
            )

        seen.add(index)

        item["index_number"] = str(
            index
        ).zfill(3)

        item["title"] = expected[index]

    if seen != set(expected):

        raise ValueError(
            "Some findings are missing"
        )

    return priorities


# STEP 6: Save priorities in PostgreSQL

def save_priorities(
    priorities,
    vulnerabilities
):

    ids = {

        int(item["index_number"]):
            item["vulnerability_id"]

        for item in vulnerabilities

    }

    with get_connection() as conn:

        with conn.cursor() as cur:

            for item in priorities:

                index = int(
                    item["index_number"]
                )

                vulnerability_id = ids[index]

                cur.execute("""
                    INSERT INTO vulnerability_priorities (
                        vulnerability_id,
                        risk_score,
                        risk_level,
                        priority_rank,
                        risk_justification,
                        remediation_urgency,
                        scoring_factors
                    )

                    VALUES (
                        %s, %s, %s, %s,
                        %s, %s, %s
                    )

                    ON CONFLICT (vulnerability_id)

                    DO UPDATE SET

                        risk_score =
                            EXCLUDED.risk_score,

                        risk_level =
                            EXCLUDED.risk_level,

                        priority_rank =
                            EXCLUDED.priority_rank,

                        risk_justification =
                            EXCLUDED.risk_justification,

                        remediation_urgency =
                            EXCLUDED.remediation_urgency,

                        scoring_factors =
                            EXCLUDED.scoring_factors

                """, (

                    vulnerability_id,

                    item["normalized_score"],

                    item["priority_level"],

                    item["rank"],

                    item["justification"],

                    item["remediation_urgency"],

                    Jsonb(
                        item["scoring_factors"]
                    )

                ))

        conn.commit()


# STEP 7: Verify stored priority count

def count_priorities(document_id):

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                SELECT COUNT(*)
                FROM vulnerability_priorities p
                JOIN vulnerabilities v
                    ON p.vulnerability_id =
                       v.vulnerability_id
                WHERE v.document_id = %s
            """, (document_id,))

            return cur.fetchone()[0]


# STEP 8: Main prioritization pipeline

def main():

    print("=" * 55)

    print(
        "FINAL VULNERABILITY PRIORITIZATION"
    )

    print("=" * 55)

    document_id = get_document_id()

    document, vulnerabilities = load_document(
        document_id
    )

    business_context = document[
        "business_context"
    ]

    print("Document ID:", document_id)

    print("Report:", document["title"])

    print(
        "Total vulnerabilities:",
        len(vulnerabilities)
    )

    print(
        "Business context available:",
        bool(business_context)
    )

    # Prepare one final model input

    input_data = prepare_input(
        vulnerabilities,
        business_context
    )

    print(
        "Model input characters:",
        len(json.dumps(input_data))
    )

    # Single final Gemma assessment

    assessment = assess_vulnerabilities(
        input_data
    )

    raw_file = (
        OUTPUTS / "raw_prioritization.json"
    )

    raw_file.write_text(

        json.dumps(
            assessment,
            indent=4,
            ensure_ascii=False
        ),

        encoding="utf-8"

    )

    # Verify all findings are included

    priorities = validate_assessment(
        assessment,
        vulnerabilities
    )

    print(
        "[PASS] All vulnerability indexes verified"
    )

    # Calculate risk scores and rankings

    verified = calculate_priorities(
        priorities,
        business_context
    )

    expected_indexes = {
        int(item["index_number"])
        for item in vulnerabilities
    }

    actual_indexes = {
        int(item["index_number"])
        for item in verified
    }

    if (
        len(verified) != len(vulnerabilities)
        or actual_indexes != expected_indexes
    ):

        raise ValueError(
            "Calculated priority coverage mismatch"
        )

    ranks = [
        item["rank"]
        for item in verified
    ]

    if sorted(ranks) != list(
        range(1, len(verified) + 1)
    ):

        raise ValueError(
            "Invalid priority ranks"
        )

    print(
        "[PASS] Risk scoring and ranking completed"
    )

    # Store verified priorities

    save_priorities(
        verified,
        vulnerabilities
    )

    stored_count = count_priorities(
        document_id
    )

    if stored_count != len(vulnerabilities):

        raise ValueError(
            "Stored priority count mismatch"
        )

    # Generate final JSON

    output = {

        "document_id": document_id,

        "report_title": document["title"],

        "total_vulnerabilities":
            len(verified),

        "business_context_available":
            bool(business_context),

        "priorities":
            verified

    }

    output_file = (
        OUTPUTS / "final_priorities.json"
    )

    output_file.write_text(

        json.dumps(
            output,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        ),

        encoding="utf-8"

    )

    update_document_status(
        document_id,
        "prioritization_completed"
    )

    print("\n" + "=" * 55)

    print("FINAL PRIORITIZATION RESULTS")

    print("=" * 55)

    for item in verified:

        print(

            f"Rank {item['rank']} | "
            f"{item['title']} | "
            f"Score: {item['normalized_score']} | "
            f"{item['priority_level']}"

        )

    print(
        "\nPostgreSQL priorities:",
        stored_count
    )

    print(
        "Final JSON:",
        output_file
    )

    print(
        "[PASS] Final prioritization completed"
    )


if __name__ == "__main__":

    main()
