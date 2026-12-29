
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
from prompts.assessment_standards_prompt import ASSESSMENT_SYSTEM_PROMPT
from assessment_standards import apply_assessment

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

# Select enrichment inference provider
LLM_PROVIDER = os.getenv(
    "LLM_PROVIDER", "local"
).strip().lower()

if LLM_PROVIDER == "gemini":
    ENRICHMENT_MODEL = os.getenv(
        "GEMINI_MODEL",
        "gemini-3.5-flash-lite"
    )
    ENRICHMENT_BASE_URL = (
        "https://generativelanguage.googleapis.com/v1beta/openai/"
    )
    ENRICHMENT_API_KEY = os.environ["GEMINI_API_KEY"]
    ENRICHMENT_OPTIONS = {}

elif LLM_PROVIDER == "local":
    ENRICHMENT_MODEL = os.environ["LLM_MODEL"]
    ENRICHMENT_BASE_URL = os.environ["LLM_BASE_URL"]
    ENRICHMENT_API_KEY = os.environ["LLM_API_KEY"]
    ENRICHMENT_OPTIONS = {
        "extra_body": {"reasoning_effort": "none"}
    }

else:
    raise ValueError("Unsupported provider: " + LLM_PROVIDER)

client = OpenAI(
    base_url=ENRICHMENT_BASE_URL,
    api_key=ENRICHMENT_API_KEY,
    timeout=900,
    max_retries=3 if LLM_PROVIDER.lower() == "gemini" else 0
)

print("[CONFIG] Enrichment provider:", LLM_PROVIDER)
print("[CONFIG] Enrichment model:", ENRICHMENT_MODEL)



# ==========================================
# STEP 1: COMMON GEMMA FUNCTION
# ==========================================

def call_gemma(system_prompt, input_data):

    start = time.perf_counter()
    response = client.chat.completions.create(
        model=ENRICHMENT_MODEL,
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
    , **ENRICHMENT_OPTIONS)

    usage = response.usage
    print(f"[PERFORMANCE] Enrichment AI: {time.perf_counter()-start:.2f}s | "
          f"prompt tokens={getattr(usage, 'prompt_tokens', None)} | "
          f"completion tokens={getattr(usage, 'completion_tokens', None)} | "
          f"reasoning tokens={getattr(getattr(usage, 'completion_tokens_details', None), 'reasoning_tokens', None)}", flush=True)
    choice = response.choices[0]

    if choice.finish_reason == "length":
        raise ValueError("Model output truncated")

    result = choice.message.content

    if not result:
        raise ValueError("Empty model response")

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

    # Target authoritative sources for Broken Access Control
    if str(vulnerability["index_number"]).zfill(3) == "011":
        if vulnerability["title"].strip().casefold() == "broken access control":
            summary["search_query"] = (
                "OWASP Broken Access Control CWE-639 CWE-862 "
                "authorization IDOR"
            )

    query = summary.get("search_query")

    if not isinstance(query, str) or not query.strip():
        raise ValueError("Search query missing")

    summary["search_query"] = query.strip() + " OWASP 2025 CVSS severity mitigation"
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
        print("[SKIP] External query not approved", flush=True)
        return None
    start = time.perf_counter()
    results = filter_results(search_vulnerability(query))
    print(f"[PERFORMANCE] Search: {time.perf_counter()-start:.2f}s | {len(results)} usable results", flush=True)
    return results


def assess_standards(record, source, evidence):
    context = os.getenv("RISK_BUSINESS_CONTEXT", "").strip()
    assessment = call_gemma(ASSESSMENT_SYSTEM_PROMPT, {"original_vulnerability": source, "enriched_vulnerability": record, "approved_search_results": evidence, "business_context": context})
    return validate_record(apply_assessment(record, source, assessment, context))

def source_only(vulnerability, status):
    # No external evidence: preserve original report data, do not invent new facts.
    record = dict(vulnerability)
    record["reference_links"] = []
    record["enrichment_status"] = status
    return assess_standards(record, vulnerability, [])


def validate_record(record):
    valid, errors = validate_extraction({
        "total_vulnerabilities": 1,
        "vulnerabilities": [record]
    })
    if not valid:
        raise ValueError(str(errors))
    return record


def enrich_one(vulnerability, approval_callback=None, prepared_summary=None):
    summary = prepared_summary if prepared_summary is not None else generate_summary(vulnerability)
    primary = summary["search_query"]
    fallback = fallback_search_query(summary)
    attempted = set()
    searched = False

    def search_once(query):
        nonlocal searched
        if not query or query in attempted:
            return []
        attempted.add(query)
        found = approved_search(query, approval_callback)
        if found is None:
            return []
        searched = True
        return found

    results = search_once(primary)
    if not results:
        results = search_once(fallback)
    if not results:
        status = "no_usable_search_results" if searched else "search_skipped"
        print(f"[SOURCE ONLY] {vulnerability['index_number']}: {status}", flush=True)
        return source_only(vulnerability, status)

    def assess(prompt, evidence):
        enriched = call_gemma(prompt, {
            "original_vulnerability": vulnerability,
            "generated_summary": summary,
            "search_results": evidence
        })
        # Preserve source IDs, evidence, CVSS and asset metadata.
        for field in ("index_number", "steps_to_reproduce", "poc", "cvss_score",
                      "source_id", "source_severity", "affected_asset", "port"):
            if field in vulnerability:
                enriched[field] = vulnerability[field]
        allowed = {item["url"] for item in evidence}
        links = enriched.get("reference_links", [])
        enriched["reference_links"] = list(dict.fromkeys(
            link for link in links if isinstance(link, str) and link in allowed
        )) if isinstance(links, list) else []
        return enriched

    enriched = assess(ENRICHMENT_SYSTEM_PROMPT, results)
    if not enriched["reference_links"]:
        # A fallback is used only if separately approved, and at most once.
        extra = search_once(fallback)
        results = list({item["url"]: item for item in results + extra}.values())
        enriched = assess(ENRICHMENT_SYSTEM_PROMPT + "\nCopy supporting URLs exactly from search_results; do not invent references.", results)
    if not enriched["reference_links"]:
        print(f"[SOURCE ONLY] {vulnerability['index_number']}: no verified reference URLs", flush=True)
        return source_only(vulnerability, "no_supported_references")

    enriched["enrichment_status"] = "internet_enriched"
    return assess_standards(enriched, vulnerability, results)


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
    approved_queries = set()
    rejected_queries = set()
    prepared_summaries = {}
    batch_decided = False
    

    approval_seconds = []

    def safe_approval(query):
        with approval_lock:
            if query in approved_queries:
                return True
            if query in rejected_queries or batch_decided:
                return False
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
            approval_callback=safe_approval,
            prepared_summary=prepared_summaries.get(
                int(vulnerability["index_number"])
            )
        )

    pending = [
        (position, vulnerability)
        for position, vulnerability in enumerate(vulnerabilities, 1)
        if int(vulnerability["index_number"]) not in completed_ids
    ]


    if pending and approval_callback is None:
        print("Preparing search queries...", flush=True)

        with ThreadPoolExecutor(max_workers=3) as pool:
            summaries = list(pool.map(
                generate_summary,
                [v for _, v in pending]
            ))

        queries = []

        for (_, vulnerability), summary in zip(pending, summaries):
            prepared_summaries[int(vulnerability["index_number"])] = summary

            for query in (
                summary["search_query"],
                fallback_search_query(summary)
            ):
                if query and query not in queries:
                    queries.append(query)

        print("\nBATCH SEARCH APPROVAL")
        print("=" * 60)

        for i, query in enumerate(queries, 1):
            print(f"{i}. {query}")

        print("\nReview every displayed query.")
        print("Type all only if every query is safe.")
        print("Otherwise enter approved numbers separated by commas, or none to skip external searches.")

        print(
            "BATCH_APPROVAL_REQUIRED=" + json.dumps(
                queries, ensure_ascii=True
            ),
            flush=True
        )

        answer = input("Approval: ").strip().lower()

        if answer == "all":
            approved_queries.update(queries)
        else:
            numbers = {
                int(x.strip()) for x in answer.split(",")
                if x.strip().isdigit()
            }

            approved_queries.update(
                q for i, q in enumerate(queries, 1)
                if i in numbers
            )

        rejected_queries.update(set(queries) - approved_queries)
        batch_decided = True

        if not approved_queries:
            print("[SKIP] No external queries approved. Continuing with source data.", flush=True)

        print("Approved queries:", len(approved_queries))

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
                print("[PASS] Finding processed and stored in PostgreSQL:", enriched.get("enrichment_status", "unknown"))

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

        print("[PASS] All vulnerabilities processed (including source-only findings)")

        print("[PASS] All vulnerabilities stored")

        print("[PASS] PostgreSQL count verified")


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    main()
