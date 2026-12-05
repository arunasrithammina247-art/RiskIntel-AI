
def normalize_index_number(value):
    import re
    match = re.fullmatch(
        r"(?:finding\s*)?(\d+)",
        str(value).strip(),
        re.IGNORECASE
    )
    if not match:
        raise ValueError(f"Invalid finding index: {value}")
    return int(match.group(1))


import os
import sys
import json
from pathlib import Path
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import time
from dotenv import load_dotenv
from openai import OpenAI
from pipeline_config import OUTPUTS, PARSED_DIR, REPORT_TITLE

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

from prompts.extraction_prompt import EXTRACTION_SYSTEM_PROMPT
from validate_extraction import validate_extraction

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


# STEP 1: Locate parsed report content
def load_parsed_content():

    parsed_dir = PARSED_DIR

    files = list(
        parsed_dir.rglob("*content_list.json")
    )

    if not files:
        raise FileNotFoundError(
            "Parsed content JSON not found."
        )

    if len(files) != 1:
        raise RuntimeError(
            "Multiple parsed reports found. "
            "Select the correct content-list file."
        )

    file_path = files[0]

    print("Using parsed file:", file_path)

    content = json.loads(
        file_path.read_text(encoding="utf-8")
    )

    if not isinstance(content, list):
        raise ValueError(
            "Unexpected parsed content format"
        )

    return content


# STEP 2: Organize content by page
def organize_pages(content):

    pages = defaultdict(list)

    for item in content:

        page = item.get("page_idx", 0)

        selected = {
            key: item[key]
            for key in (
                "type",
                "text",
                "table_body",
                "table_caption",
                "img_path",
                "img_caption",
                "img_footnote",
                "page_idx"
            )
            if key in item
        }

        pages[page].append(selected)

    return pages


# STEP 3: Extract vulnerabilities using Gemma
def extract_page(page_number, blocks):

    page_content = json.dumps(
        blocks,
        ensure_ascii=False
    )

    user_prompt = f"""
    Analyze the following report page.

    Page number: {page_number + 1}

    Extract detailed vulnerability findings only.

    Do not count findings mentioned only in an
    executive summary, index or overview table.

    If no detailed finding exists, return an empty
    vulnerabilities list and total_vulnerabilities 0.

    Preserve screenshot paths from the supplied data.
    Do not invent image paths.

    REPORT CONTENT:
    {page_content}
    """

    start = time.perf_counter()
    response = client.chat.completions.create(
        model=os.environ["LLM_MODEL"],
        messages=[
            {
                "role": "system",
                "content": EXTRACTION_SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],
        temperature=0.1,
        max_tokens=3000
    , extra_body={"reasoning_effort": "none"})

    usage = response.usage
    print(f"[PERFORMANCE] Extraction page {page_number+1}: {time.perf_counter()-start:.2f}s | "
          f"prompt tokens={getattr(usage, 'prompt_tokens', None)} | "
          f"completion tokens={getattr(usage, 'completion_tokens', None)} | "
          f"reasoning tokens={getattr(getattr(usage, 'completion_tokens_details', None), 'reasoning_tokens', None)}", flush=True)

    if response.choices[0].finish_reason == "length":
        raise ValueError(
            "Model response exceeded output limit"
        )

    result = response.choices[0].message.content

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
    if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
        for item in data["vulnerabilities"]:
            if isinstance(item, dict) and "index_number" in item:
                number = normalize_index_number(item["index_number"])
                if number <= 0: raise ValueError("Invalid finding index")
                item["index_number"] = str(number).zfill(3)

    valid, errors = validate_extraction(data)

    if not valid:
        raise ValueError(
            "Invalid extraction: " + str(errors)
        )

    return data


# STEP 4: Extract and checkpoint each successfully processed page.
from pdf_cache import atomic_json, read_json

def main():
    content = load_parsed_content()
    pages = organize_pages(content)
    checkpoint = OUTPUTS / "extraction_pages.json"
    previous = read_json(checkpoint) if checkpoint.exists() else {"pages": {}}
    completed = previous["pages"]
    findings = {}
    failed_pages = []

    def merge(records):
        updated = findings.copy()
        for record in records:
            item = dict(record)
            index = str(normalize_index_number(item["index_number"]))
            if int(index) <= 0: raise ValueError("Invalid finding index")
            item["index_number"] = index.zfill(3)
            if index in updated and updated[index] != item:
                raise ValueError(f"Conflicting finding {index}")
            updated[index] = item
        findings.update(updated)

    # Only model calls run concurrently. Merge and checkpoint writes remain
    # on the main thread in page order, so conflicting finding IDs still fail.
    pending = []
    for number, blocks in sorted(pages.items()):
        key = str(number+1)
        if key in completed:
            merge(completed[key])
            print(f"[SKIP] Page {key} already extracted",flush=True)
        else:
            pending.append((number, blocks))
    workers = min(3, max(1, int(os.getenv("RISK_EXTRACTION_WORKERS", "3"))))
    print(f"[PERFORMANCE] Extraction workers: {workers}", flush=True)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        # Submit bounded groups, not a queue of unbounded model requests.
        for offset in range(0, len(pending), workers):
            batch = pending[offset:offset+workers]
            futures = []
            for number, blocks in batch:
                print(f"Processing page {number+1}",flush=True)
                futures.append((number, executor.submit(extract_page,number,blocks)))
            for number, future in futures:
                key = str(number+1)
                try:
                    result = future.result()
                    merge(result["vulnerabilities"])
                    completed[key] = result["vulnerabilities"]
                    atomic_json(checkpoint,{"pages":completed})
                except Exception as error:
                    failed_pages.append(number+1)
                    print(f"[FAIL] Page {key}: {error}",flush=True)
    records = sorted(findings.values(), key=lambda x:normalize_index_number(x["index_number"]))
    final = {"report_title":REPORT_TITLE,"total_vulnerabilities":len(records),"vulnerabilities":records,"failed_pages":failed_pages}
    valid, errors = validate_extraction(final)
    if not valid: raise ValueError(str(errors))
    target = OUTPUTS / ("vulnerabilities_partial.json" if failed_pages else "vulnerabilities.json")
    atomic_json(target,final)
    if not failed_pages: (OUTPUTS/"vulnerabilities_partial.json").unlink(missing_ok=True)
    print(f"Extracted {len(records)} findings; failed pages: {failed_pages}",flush=True)
    raise SystemExit(1 if failed_pages else 0)

if __name__ == "__main__":
    main()
