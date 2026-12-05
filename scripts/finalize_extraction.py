
import json
import re
import html

from pathlib import Path

from validate_extraction import validate_extraction


from pipeline_config import ROOT, OUTPUTS, PARSED_DIR


# STEP 1: Read source CVSS and CWE values

def read_source_metadata():

    files = list(
        PARSED_DIR.rglob(
            "*content_list.json"
        )
    )

    if len(files) != 1:
        raise ValueError(
            "Expected exactly one parsed report"
        )

    content = json.loads(
        files[0].read_text(encoding="utf-8")
    )

    metadata = {}

    for item in content:

        table = item.get("table_body", "")

        if not table:
            continue

        text = html.unescape(
            re.sub(r"<[^>]+>", " ", table)
        )

        text = " ".join(text.split())

        header = text.split(
            "VULNERABLE LOCATION"
        )[0]

        finding = re.search(
            r"\bFINDING\s+(\d+)\b",
            header,
            re.IGNORECASE
        )

        cvss = re.search(
            r"\bCVSS\s*[:=]?\s*"
            r"(\d+(?:\.\d+)?|N/A|-)(?=\s|$)",
            header,
            re.IGNORECASE
        )

        cwe = re.search(
            r"\bCWE-\d+\b",
            header,
            re.IGNORECASE
        )

        if not finding or not cvss:
            continue

        index = str(
            int(finding.group(1))
        ).zfill(3)

        raw_score = cvss.group(1)

        score = (
            None
            if raw_score.upper() in ("N/A", "-")
            else float(raw_score)
        )

        if score is not None and not 0 <= score <= 10:
            raise ValueError(
                f"Invalid source CVSS: {index}"
            )

        record = {
            "cvss_score": score,
            "cwe_id": cwe.group(0).upper()
                if cwe else None,
            "source_page": item["page_idx"] + 1
        }

        if index in metadata:
            if metadata[index] != record:
                raise ValueError(
                    f"Conflicting source data: {index}"
                )

        metadata[index] = record

    return metadata


# STEP 2: Load recovered vulnerabilities

def main():

    candidates = [
        OUTPUTS / "vulnerabilities_partial.json",
        OUTPUTS / "vulnerabilities.json"
    ]

    input_file = next(
        (path for path in candidates if path.is_file()),
        None
    )

    if input_file is None:
        raise FileNotFoundError(
            "No extraction output found"
        )

    print("Validating:", input_file.name)

    data = json.loads(
        input_file.read_text(encoding="utf-8")
    )

    vulnerabilities = data["vulnerabilities"]

    metadata = read_source_metadata()

    print("=" * 55)
    print("FINAL EXTRACTION VERIFICATION")
    print("=" * 55)

    print(
        "Recovered vulnerabilities:",
        len(vulnerabilities)
    )

    print(
        "Source findings:",
        len(metadata)
    )

    extracted_indexes = {
        str(int(item["index_number"])).zfill(3)
        for item in vulnerabilities
    }

    source_indexes = set(metadata)
    if not metadata:
        raise ValueError("No recognized source finding tables; manual review required")
    if len(extracted_indexes) != len(vulnerabilities):
        raise ValueError("Duplicate finding IDs")
    failed_pages = set(data.get("failed_pages", []))
    if failed_pages:
        source_pages = {item["source_page"] for item in metadata.values()}
        if failed_pages & source_pages:
            raise ValueError(f"Failed detailed source pages: {sorted(failed_pages & source_pages)}")
        content = json.loads(next(PARSED_DIR.rglob("*content_list.json")).read_text(encoding="utf-8"))
        for page in failed_pages:
            blocks = [item for item in content if item.get("page_idx") == page-1]
            page_text = " ".join(str(item.get("text", "")) + " " + str(item.get("table_caption", "")) + " " + str(item.get("table_body", "")) for item in blocks)
            plain = html.unescape(re.sub(r"<[^>]+>", " ", page_text))
            if not re.search(r"executive\s+summary|overview|table\s+of\s+contents|summary\s+of\s+(?:findings|vulnerabilities)|vulnerability\s+summary|findings\s+summary", plain, re.I) or re.search(r"vulnerable\s+location|steps\s+to\s+reproduce|proof\s+of\s+concept", plain, re.I):
                raise ValueError(f"Failed page {page} requires manual review")
        print(f"[PASS] Failed pages recognized as summary/index pages: {sorted(failed_pages)}")

    if extracted_indexes != source_indexes:

        print(
            "Missing findings:",
            sorted(source_indexes - extracted_indexes)
        )

        print(
            "Unexpected findings:",
            sorted(extracted_indexes - source_indexes)
        )

        raise ValueError("Finding index mismatch")

    restored_scores = 0

    corrected_cwe = 0

    # STEP 3: Restore original report values

    for item in vulnerabilities:

        index = str(
            int(item["index_number"])
        ).zfill(3)

        item["index_number"] = index

        source = metadata[index]

        old_score = item.get("cvss_score")

        new_score = source["cvss_score"]

        if old_score != new_score:

            print(
                f"Finding {index}: CVSS "
                f"{old_score} -> {new_score}"
            )

            restored_scores += 1

        item["cvss_score"] = new_score

        source_cwe = source["cwe_id"]

        if source_cwe is not None:

            if item.get("cwe_id") != source_cwe:

                print(
                    f"Finding {index}: CWE "
                    f"{item.get('cwe_id')} -> "
                    f"{source_cwe}"
                )

                corrected_cwe += 1

            item["cwe_id"] = source_cwe

    # STEP 4: Sort findings

    vulnerabilities.sort(
        key=lambda item: int(
            item["index_number"]
        )
    )

    final_output = {
        "report_title": data.get("report_title"),
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "failed_pages": [],
        "reviewed_summary_pages": sorted(failed_pages)
    }

    # STEP 5: Validate final JSON

    valid, errors = validate_extraction(
        final_output
    )

    if not valid:
        raise ValueError(str(errors))

    # STEP 6: Save final extraction

    output_file = (
        OUTPUTS / "vulnerabilities.json"
    )

    output_file.write_text(
        json.dumps(
            final_output,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 55)

    print("FINAL EXTRACTION RESULTS")

    print("=" * 55)

    print(
        "Total vulnerabilities:",
        len(vulnerabilities)
    )

    print(
        "CVSS values restored or corrected:",
        restored_scores
    )

    print(
        "CWE values corrected:",
        corrected_cwe
    )

    print("Output:", output_file)

    print("[PASS] Source finding indexes matched")

    print("[PASS] Source CVSS values verified")

    print("[PASS] JSON structure validated")


if __name__ == "__main__":
    main()
