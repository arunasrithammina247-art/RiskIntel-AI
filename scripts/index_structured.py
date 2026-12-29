import asyncio
import json

from pipeline_config import (
    OUTPUTS,
    RAG_WORKSPACE,
    REPORT_TITLE
)

from rag_pipeline import create_rag
from validate_extraction import validate_extraction
from pdf_cache import atomic_json


async def main():

    source = OUTPUTS / "vulnerabilities.json"

    data = json.loads(
        source.read_text(encoding="utf-8")
    )

    valid, errors = validate_extraction(data)

    if not valid:
        raise ValueError(str(errors))

    records = data["vulnerabilities"]

    documents = []

    for v in records:

        content = {
            "report": REPORT_TITLE,
            "finding_id": v["index_number"],
            "source_id": v.get("source_id"),
            "title": v["title"],
            "cwe": v.get("cwe_id"),
            "cve": v.get("cve_ids"),
            "cvss": v.get("cvss_score"),
            "severity": v.get("source_severity"),
            "asset": v.get("affected_asset"),
            "port": v.get("port"),
            "description": v.get("description"),
            "remediation": v.get("remediation")
        }

        documents.append(
            json.dumps(
                content,
                ensure_ascii=False,
                indent=2
            )
        )

    print("[CONFIG] Workspace:", RAG_WORKSPACE)

    print(
        "[CONFIG] Vulnerabilities to index:",
        len(documents)
    )

    rag, light_rag = await create_rag()

    try:

        await light_rag.ainsert(documents)

        print("[PASS] Structured indexing completed")

    finally:

        await light_rag.finalize_storages()

    atomic_json(
        OUTPUTS / "structured_index.json",
        {
            "workspace": RAG_WORKSPACE,
            "total_vulnerabilities": len(records),
            "status": "indexed"
        }
    )

    print("[PASS] Knowledge index checkpoint saved")


if __name__ == "__main__":
    asyncio.run(main())
