
import os
import sys
import json
import re
import time

from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI
from urllib.parse import urlparse

from pipeline_config import PDF_PATH, OUTPUTS, REPORT_TITLE

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

from prompts.summary_prompt import SUMMARY_SYSTEM_PROMPT
from prompts.enrichment_prompt import ENRICHMENT_SYSTEM_PROMPT

from searxng_client import search_vulnerability
from validate_extraction import validate_extraction

from pdf_cache import atomic_json, read_json
from postgres_storage import (
    get_connection,
    register_user,
    register_document,
    save_vulnerability,
    update_document_status,
    count_vulnerabilities
)

load_dotenv(
    ROOT / ".env",
    override=False,
    interpolate=False
)

client = OpenAI(
    base_url=os.environ["LLM_BASE_URL"],
    api_key=os.environ["LLM_API_KEY"],
    timeout=900,
    max_retries=0
)


# ==========================================
# STEP 1: COMMON GEMMA FUNCTION
# ==========================================

def call_gemma(system_prompt, input_data):

    start = time.perf_counter()
    response = client.chat.completions.create(
        model=os.environ["LLM_MODEL"],
        messages=[
            {
                "role": "system",
                "content": system_prompt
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
        max_tokens=3000
    , extra_body={"reasoning_effort": "none"})

    usage = response.usage
    print(f"[PERFORMANCE] Enrichment AI: {time.perf_counter()-start:.2f}s | "
          f"prompt tokens={getattr(usage, 'prompt_tokens', None)} | "
          f"completion tokens={getattr(usage, 'completion_tokens', None)} | "
          f"reasoning tokens={getattr(getattr(usage, 'completion_tokens_details', None), 'reasoning_tokens', None)}", flush=True)
    choice = response.choices[0]

    if choice.finish_reason == "length":
        raise ValueError("Gemma output truncated")

    result = choice.message.content

    if not result:
        raise ValueError("Empty Gemma response")

    result = result.strip()

    if result.startswith("```json"):
        result = result[7:].strip()

    elif result.startswith("```"):
        result = result[3:].strip()

    if result.endswith("```"):
        result = result[:-3].strip()

    data = json.loads(result)

    if not isinstance(data, dict):
        raise ValueError("Expected JSON object")

    return data


# ==========================================
# STEP 2: GENERATE VULNERABILITY SUMMARY
# ==========================================

def generate_summary(vulnerability):

    summary = call_gemma(
        SUMMARY_SYSTEM_PROMPT,
        vulnerability
    )

    if summary.get("index_number") != vulnerability["index_number"]:
        raise ValueError("Summary index mismatch")

    query = summary.get("search_query")

    if not isinstance(query, str) or not query.strip():
        raise ValueError("Search query missing")

    return summary


# ==========================================
# STEP 3: FILTER SEARCH RESULTS
# ==========================================

def filter_results(results):

    filtered = []

    for result in results:

        parsed = urlparse(result["url"])
        hostname = parsed.hostname or ""

        if parsed.scheme != "https":
            continue

        if "." not in hostname:
            continue

        filtered.append(result)

    return filtered


# ==========================================
# STEP 4: ENRICH ONE VULNERABILITY
# ==========================================

def fallback_search_query(summary):
    cwe = summary.get("tentative_cwe_id")
    if isinstance(cwe, str) and re.fullmatch(r"CWE-[1-9][0-9]*", cwe.strip(), re.I):
        candidate = f"{cwe.strip().upper()} vulnerability mitigation OWASP"
    else:
        # Only shorten the generated technical query, never add report evidence.
        words = summary["search_query"].split()
        candidate = " ".join(words[:6]) if len(words) > 6 else ""
    if not candidate or candidate.casefold() == summary["search_query"].strip().casefold():
        return None
    return candidate


def approved_search(query, approval_callback=None):
    # Each external query, including any fallback, requires its own approval.
    if approval_callback is None:
        print("SEARCH_APPROVAL_REQUIRED=" + json.dumps(query, ensure_ascii=True), flush=True)
        approved = input("Is this query safe to search externally? (y/n):\n").strip().lower() == "y"
    else:
        approved = bool(approval_callback(query))
    if not approved:
        raise ValueError("Search query not approved")
    start = time.perf_counter()
    results = filter_results(search_vulnerability(query))
    print(f"[PERFORMANCE] Search: {time.perf_counter()-start:.2f}s | {len(results)} usable results", flush=True)
    return results


def enrich_one(vulnerability, approval_callback=None):

    print("Generating technical summary...")

    summary = generate_summary(vulnerability)

    print("Search query:", summary["search_query"])

    results = approved_search(summary["search_query"], approval_callback)
    if not results:
        fallback = fallback_search_query(summary)
        if fallback:
            print("[RETRY] No usable sources; requesting approval for a shorter query", flush=True)
            results = approved_search(fallback, approval_callback)
    if not results:
        raise ValueError("No usable search results")

    print("Usable search results:", len(results))

    print("Validating vulnerability using Gemma...")

    enriched = call_gemma(
        ENRICHMENT_SYSTEM_PROMPT,
        {
            "original_vulnerability": vulnerability,
            "generated_summary": summary,
            "search_results": results
        }
    )

    # Preserve original report evidence

    enriched["index_number"] = vulnerability[
        "index_number"
    ]

    enriched["steps_to_reproduce"] = vulnerability[
        "steps_to_reproduce"
    ]

    enriched["poc"] = vulnerability["poc"]

    enriched["cvss_score"] = vulnerability[
        "cvss_score"
    ]

    # Validate reference links

    allowed_links = {
        result["url"]
        for result in results
    }

    links = enriched.get("reference_links", [])

    if not isinstance(links, list):
        raise ValueError("Invalid reference links")

    enriched["reference_links"] = list(
        dict.fromkeys(
            link for link in links
            if isinstance(link, str)
            and link in allowed_links
        )
    )

    if not enriched["reference_links"]:
        raise ValueError(
            "No supporting reference links"
        )

    # Validate vulnerability structure

    valid, errors = validate_extraction({
        "total_vulnerabilities": 1,
        "vulnerabilities": [enriched]
    })

    if not valid:
        raise ValueError(str(errors))

    return enriched


# ==========================================
# STEP 5: MAIN ENRICHMENT LOOP
# ==========================================

def main(approval_callback=None):

    input_file = OUTPUTS / "vulnerabilities.json"

    if not input_file.exists():
        raise FileNotFoundError(
            "Complete extraction output not found"
        )

    data = json.loads(
        input_file.read_text(encoding="utf-8")
    )

    valid, errors = validate_extraction(data)

    if not valid:
        raise ValueError(str(errors))

    vulnerabilities = data["vulnerabilities"]

    enriched_records = []
    failed_records = []

    total = len(vulnerabilities)

    if total == 0:
        raise ValueError(
            "No vulnerabilities available for enrichment"
        )

    # Register application user

    user_id = register_user("demo_user")

    print("User ID:", user_id)

    # Get optional business context

    business_context = (
        os.getenv("RISK_BUSINESS_CONTEXT", "").strip()
        or None
    )

    # Register uploaded PDF

    progress_file = OUTPUTS / "enrichment_progress.json"
    if progress_file.exists():
        previous = read_json(progress_file)
        document_id = previous["document_id"]
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT user_id, file_path, total_vulnerabilities, business_context FROM documents WHERE document_id = %s", (document_id,))
                row = cur.fetchone()
        if not row or row[0] != user_id or Path(row[1]).resolve() != PDF_PATH.resolve() or row[2] != total or row[3] != business_context:
            raise ValueError("Enrichment checkpoint does not match database document")
        enriched_records = previous["vulnerabilities"]
        valid, errors = validate_extraction({"total_vulnerabilities":len(enriched_records), "vulnerabilities":enriched_records})
        if not valid: raise ValueError(str(errors))
        expected = {int(item["index_number"]) for item in vulnerabilities}
        if not {int(item["index_number"]) for item in enriched_records} <= expected:
            raise ValueError("Unexpected checkpoint findings")
        # Idempotent upsert repairs a missing database row without external search.
        for item in enriched_records:
            save_vulnerability(document_id,item)
    else:
        document_id = register_document(user_id=user_id, file_path=PDF_PATH,
            title=data.get("report_title") or REPORT_TITLE, total_vulnerabilities=total,
            business_context=business_context)
        atomic_json(progress_file,{"document_id":document_id,"total_vulnerabilities":total,"enriched_count":0,"vulnerabilities":[],"failed_records":[]})
    completed_ids = {int(item["index_number"]) for item in enriched_records}
    update_document_status(document_id,"enrichment_in_progress")

    print("Document ID:", document_id)

    print("=" * 50)
    print("VULNERABILITY ENRICHMENT")
    print("Total vulnerabilities:", total)
    print("=" * 50)

    # Process every vulnerability

    from concurrent.futures import ThreadPoolExecutor, as_completed
    from threading import Lock

    approval_lock = Lock()

    approval_seconds = []

    def safe_approval(query):
        with approval_lock:
            start = time.perf_counter()
            try:
                if approval_callback is not None:
                    return bool(approval_callback(query))
                print("SEARCH_APPROVAL_REQUIRED=" + json.dumps(query, ensure_ascii=True), flush=True)
                return input("Is this query safe to search externally? (y/n):\n").strip().lower() == "y"
            finally:
                elapsed = time.perf_counter() - start
                approval_seconds.append(elapsed)
                print(f"[PERFORMANCE] Search approval wait: {elapsed:.2f}s", flush=True)

    def process_finding(position, vulnerability):
        print(
            f"Processing {position}/{total}: "
            f"{vulnerability['title']}",
            flush=True
        )

        return enrich_one(
            vulnerability,
            approval_callback=safe_approval
        )

    pending = [
        (position, vulnerability)
        for position, vulnerability in enumerate(vulnerabilities, 1)
        if int(vulnerability["index_number"]) not in completed_ids
    ]

    print("[PERFORMANCE] Enrichment workers: 3", flush=True)

    with ThreadPoolExecutor(max_workers=3) as executor:

        futures = {
            executor.submit(process_finding, position, vulnerability):
            vulnerability
            for position, vulnerability in pending
        }

        for future in as_completed(futures):
            vulnerability = futures[future]

            try:
                enriched = future.result()

                vulnerability_id = save_vulnerability(
                    document_id, enriched
                )

                enriched_records.append(enriched)

                print("Vulnerability ID:", vulnerability_id)
                print("[PASS] Enriched and stored in PostgreSQL")

            except Exception as error:
                failed_records.append({
                    "index_number": vulnerability["index_number"],
                    "title": vulnerability["title"],
                    "error": str(error)
                })

                print("[FAIL]", str(error))

            atomic_json(progress_file, {
                "document_id": document_id,
                "total_vulnerabilities": total,
                "enriched_count": len(enriched_records),
                "vulnerabilities": enriched_records,
                "failed_records": failed_records
            })

    print(f"[PERFORMANCE] Total approval wait (serialized): {sum(approval_seconds):.2f}s", flush=True)

    # Also refresh checkpoint if all findings were already completed.
    enriched_records.sort(key=lambda item:int(item["index_number"]))
    atomic_json(progress_file, {"document_id":document_id,"total_vulnerabilities":total,
        "enriched_count":len(enriched_records),"vulnerabilities":enriched_records,"failed_records":failed_records})

    # ======================================
    # STEP 6: VERIFY POSTGRESQL RECORDS
    # ======================================

    stored_count = count_vulnerabilities(
        document_id
    )

    is_complete = (
        not failed_records
        and stored_count == total
        and len(enriched_records) == total
    )

    # ======================================
    # STEP 7: SAVE FINAL ENRICHED JSON
    # ======================================

    if is_complete:
        filename = "enriched_vulnerabilities.json"

    else:
        filename = "enriched_vulnerabilities_partial.json"

    output_file = OUTPUTS / filename

    final_output = {
        "report_title": data.get("report_title") or REPORT_TITLE,
        "total_vulnerabilities": len(
            enriched_records
        ),
        "vulnerabilities": enriched_records
    }

    output_file.write_text(
        json.dumps(
            final_output,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    # ======================================
    # STEP 8: DISPLAY FINAL RESULTS
    # ======================================

    print("\n" + "=" * 50)
    print("ENRICHMENT RESULTS")
    print("=" * 50)

    print("Document ID:", document_id)
    print("Total:", total)
    print("Successful:", len(enriched_records))
    print("Failed:", len(failed_records))
    print("PostgreSQL records:", stored_count)
    print("Output:", output_file)

    # ======================================
    # STEP 9: UPDATE DOCUMENT STATUS
    # ======================================

    if not is_complete:

        update_document_status(
            document_id,
            "enrichment_incomplete"
        )

        print("[FAIL] Enrichment incomplete")

        raise SystemExit(1)

    else:

        update_document_status(
            document_id,
            "enrichment_completed"
        )

        print("[PASS] All vulnerabilities enriched")

        print("[PASS] All vulnerabilities stored")

        print("[PASS] PostgreSQL count verified")


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    main()
