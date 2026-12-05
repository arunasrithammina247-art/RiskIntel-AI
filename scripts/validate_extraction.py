
import json
import math
from pathlib import Path


REQUIRED_FIELDS = {
    "index_number",
    "title",
    "cwe_id",
    "cvss_score",
    "owasp_top_10",
    "cve_ids",
    "description",
    "steps_to_reproduce",
    "poc",
    "remediation"
}


# Normalize CVSS values

def normalize_cvss(score):

    if isinstance(score, str):

        score = score.strip()

        if score.lower() in (
            "n/a",
            "na",
            "none",
            "null",
            "not available",
            ""
        ):
            return None

        try:
            return float(score)

        except ValueError:
            return score

    return score


# Validate extracted vulnerability JSON

def validate_extraction(data):

    errors = []

    if not isinstance(data, dict):
        return False, ["Output must be a JSON object"]

    records = data.get("vulnerabilities")

    total = data.get("total_vulnerabilities")

    if not isinstance(records, list):
        return False, ["Invalid vulnerabilities list"]

    if type(total) is not int or total < 0:

        errors.append("Invalid vulnerability count")

    elif total != len(records):

        errors.append("Vulnerability count mismatch")

    seen_indexes = set()

    for position, record in enumerate(records, start=1):

        if not isinstance(record, dict):

            errors.append(
                f"Record {position}: Invalid object"
            )

            continue

        # Check required fields

        missing = REQUIRED_FIELDS - record.keys()

        if missing:

            errors.append(
                f"Record {position}: Missing fields {missing}"
            )

        # Validate index

        index = record.get("index_number")

        if not isinstance(index, str) or not index.strip():

            errors.append(
                f"Record {position}: Invalid index"
            )

        else:

            index = index.strip()

            if index.isdigit():
                index = str(int(index))

            if index in seen_indexes:

                errors.append(
                    f"Duplicate index: {index}"
                )

            seen_indexes.add(index)

        # Validate title

        title = record.get("title")

        if not isinstance(title, str) or not title.strip():

            errors.append(
                f"Record {position}: Missing title"
            )

        # Normalize and validate CVSS

        score = normalize_cvss(
            record.get("cvss_score")
        )

        record["cvss_score"] = score

        if score is not None:

            if (
                type(score) not in (int, float)
                or not math.isfinite(score)
                or not 0 <= score <= 10
            ):

                errors.append(
                    f"Record {position}: "
                    f"Invalid CVSS score: {score!r}"
                )

        # Validate list fields

        for field in (
            "cve_ids",
            "steps_to_reproduce",
            "remediation"
        ):

            if not isinstance(record.get(field), list):

                errors.append(
                    f"Record {position}: Invalid {field}"
                )

        # Validate POC

        poc = record.get("poc")

        if not isinstance(poc, dict):

            errors.append(
                f"Record {position}: Invalid POC"
            )

        elif not isinstance(
            poc.get("screenshots"), list
        ):

            errors.append(
                f"Record {position}: Invalid screenshots list"
            )

    return len(errors) == 0, errors


# Validate a JSON file

def validate_json_file(file_path):

    try:

        data = json.loads(
            Path(file_path).read_text(
                encoding="utf-8"
            )
        )

    except (OSError, ValueError) as error:

        return False, [str(error)]

    return validate_extraction(data)


# Independent CVSS normalization test

if __name__ == "__main__":

    assert normalize_cvss("9.3") == 9.3

    assert normalize_cvss("7.5") == 7.5

    assert normalize_cvss("N/A") is None

    assert normalize_cvss(None) is None

    assert normalize_cvss(4.4) == 4.4

    assert normalize_cvss("invalid") == "invalid"

    print("[PASS] CVSS normalization working")
