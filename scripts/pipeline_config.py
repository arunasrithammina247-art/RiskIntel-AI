
import os
from pathlib import Path


# Project root directory

ROOT = Path(__file__).resolve().parents[1]


# Default locations

DEFAULT_PDF = ROOT / "data" / "uploads" / "sample.pdf"

DEFAULT_OUTPUTS = ROOT / "outputs"


# Dynamically selected PDF

PDF_PATH = Path(
    os.environ.get(
        "RISK_PDF_PATH",
        str(DEFAULT_PDF)
    )
).resolve()


# Document-specific output directory

OUTPUTS = Path(
    os.environ.get(
        "RISK_OUTPUT_DIR",
        str(DEFAULT_OUTPUTS)
    )
).resolve()


# Parsed document location

PARSED_DIR = OUTPUTS / "parsed"


# Dynamic report title

REPORT_TITLE = PDF_PATH.name
# Document-specific RAG storage

RAG_WORKING_DIR = Path(
    os.environ.get(
        "RISK_RAG_DIR",
        str(ROOT / "data" / "rag_storage")
    )
).resolve()

RAG_WORKSPACE = os.environ.get(
    "RISK_WORKSPACE",
    "risk_v2"
)

RAG_WORKING_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# Create required directories

OUTPUTS.mkdir(
    parents=True,
    exist_ok=True
)

PARSED_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# Output files

EXTRACTION_FILE = OUTPUTS / "vulnerabilities.json"

ENRICHMENT_FILE = OUTPUTS / "enriched_vulnerabilities.json"

PROGRESS_FILE = OUTPUTS / "enrichment_progress.json"

PRIORITY_FILE = OUTPUTS / "final_priorities.json"

PDF_REPORT_FILE = OUTPUTS / "final_priorities.pdf"


# Verify configuration

if __name__ == "__main__":

    print("PIPELINE CONFIGURATION")

    print("Project root:", ROOT)

    print("PDF path:", PDF_PATH)

    print("Report title:", REPORT_TITLE)

    print("Output directory:", OUTPUTS)

    print("Parsed directory:", PARSED_DIR)

    print("PDF exists:", PDF_PATH.is_file())

    print("[PASS] Configuration loaded")
