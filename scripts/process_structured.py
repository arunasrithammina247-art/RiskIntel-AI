import json
import re
from pathlib import Path

from pipeline_config import PDF_PATH, OUTPUTS
from validate_extraction import validate_extraction
from pdf_cache import atomic_json


def key(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def text(value):
    if value is None:
        return None

    result = str(value).strip()

    if result.lower() in ("", "n/a", "na", "none", "null"):
        return None

    return result


def as_list(value):

    if value is None:
        return []

    if isinstance(value, list):
        return [str(v) for v in value if v is not None]

    value = text(value)

    if not value:
        return []

    if value.startswith("["):
        parsed = json.loads(value)
        if isinstance(parsed, list):
            return as_list(parsed)

    return [
        part.strip()
        for part in re.split(r"[\n;]+", value)
        if part.strip()
    ]


def read_records(path):

    suffix = path.suffix.lower()

    if suffix == ".json":

        data = json.loads(
            path.read_text(encoding="utf-8-sig")
        )

        if isinstance(data, list):
            return data

        if isinstance(data, dict):

            for field in ("vulnerabilities", "findings", "results"):
                if isinstance(data.get(field), list):

                    records = data[field]

                    count = data.get("total_vulnerabilities")

                    if count is not None and count != len(records):
                        raise ValueError("Declared vulnerability count mismatch")

                    return records

        raise ValueError("Unsupported JSON structure")

    elif suffix == ".xlsx":

        from openpyxl import load_workbook

        workbook = load_workbook(
            path, read_only=True, data_only=True
        )

        try:
            return read_rows(
                workbook.active.iter_rows(values_only=True)
            )
        finally:
            workbook.close()

    elif suffix == ".xls":

        import xlrd

        workbook = xlrd.open_workbook(str(path))
        sheet = workbook.sheet_by_index(0)

        try:
            return read_rows(
                sheet.row_values(i)
                for i in range(sheet.nrows)
            )
        finally:
            workbook.release_resources()

    raise ValueError("Unsupported structured input format")


def read_rows(rows):

    rows = iter(rows)
    headers = next(rows, None)

    if not headers:
        raise ValueError("Empty spreadsheet")

    names = [key(h) if h is not None else "" for h in headers]

    named = [name for name in names if name]

    if len(named) != len(set(named)):
        raise ValueError("Duplicate spreadsheet headers")

    return [
        {
            h: v for h, v in zip(names, row)
            if h
        }
        for row in rows
        if any(v is not None and str(v).strip() for v in row)
    ]


def normalize(record, position):

    if not isinstance(record, dict):
        raise ValueError(f"Invalid finding at position {position}")

    fields = {key(k): v for k, v in record.items()}

    def get(*aliases):
        for alias in aliases:
            value = fields.get(key(alias))
            if value is not None and value != "":
                return value
        return None

    title = text(get(
        "title", "vulnerability", "vulnerability_name",
        "finding", "finding_name", "name", "plugin_name"
    ))

    if not title:
        raise ValueError(f"Missing title at position {position}")

    cve = get("cve_ids", "cve", "cves")

    cve_ids = sorted(set(
        re.findall(
            r"CVE-\d{4}-\d{4,}",
            str(cve or "").upper()
        )
    ))

    poc = get("poc", "proof_of_concept", "evidence")


    # STRUCTURED_POC_DECODING
    if isinstance(poc, str) and poc.strip().startswith("{"):
        decoded = json.loads(poc)
        if isinstance(decoded, dict):
            poc = decoded

    if not isinstance(poc, dict):
        poc = {
            "description": text(poc),
            "screenshots": []
        }

    return {
        "index_number": str(position).zfill(3),

        "source_id": text(get(
            "index_number", "id", "finding_id",
            "vulnerability_id", "s_no"
        )),

        "title": title,

        "cwe_id": text(get("cwe_id", "cwe")),

        "cvss_score": get(
            "cvss_score", "cvss", "cvss_base_score"
        ),

        "source_severity": text(get(
            "severity", "risk_level", "risk_rating"
        )),

        "owasp_top_10": text(get(
            "owasp_top_10", "owasp", "category"
        )),

        "cve_ids": cve_ids,

        "description": text(get(
            "description", "details", "finding_description"
        )),

        "affected_asset": text(get(
            "affected_asset", "asset", "host", "ip", "url"
        )),

        "port": text(get("port")),

        "steps_to_reproduce": as_list(get(
            "steps_to_reproduce", "steps", "reproduction_steps"
        )),

        "poc": {
            "description": text(poc.get("description")),
            "screenshots": as_list(poc.get("screenshots"))
        },

        "remediation": as_list(get(
            "remediation", "recommendation",
            "solution", "mitigation", "recommendations"
        )),

        "reference_links": as_list(get(
            "reference_links", "references"
        ))
    }


def main():

    print("[CONFIG] Structured input:", PDF_PATH.name)

    records = read_records(PDF_PATH)

    if not records:
        raise ValueError("No vulnerability records found")

    vulnerabilities = [
        normalize(record, position)
        for position, record in enumerate(records, start=1)
    ]

    output = {
        "report_title": PDF_PATH.name,
        "source_format": PDF_PATH.suffix.lower(),
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities
    }

    valid, errors = validate_extraction(output)

    if not valid:
        raise ValueError("\n".join(errors))

    destination = OUTPUTS / "vulnerabilities.json"

    atomic_json(destination, output)

    print("[PASS] Structured report parsed")
    print("[PASS] Total vulnerabilities:", len(vulnerabilities))
    print("[PASS] Schema validation completed")
    print("[PASS] Source identifiers retained")
    print("[PASS] Output:", destination)


if __name__ == "__main__":
    main()
