
import asyncio

from pipeline_config import PDF_PATH, PARSED_DIR
from rag_pipeline import create_rag, MODEL_ERRORS


async def main():

    if not PDF_PATH.is_file():

        raise FileNotFoundError(
            f"PDF not found: {PDF_PATH}"
        )

    print("=" * 55)
    print("VULNERABILITY REPORT PROCESSING")
    print("=" * 55)

    print("PDF:", PDF_PATH.name)
    print("Output directory:", PARSED_DIR)

    rag, light_rag = await create_rag()

    try:

        await rag.process_document_complete(
            file_path=str(PDF_PATH),
            output_dir=str(PARSED_DIR),
            parse_method="auto",
            backend="pipeline"
        )

        if MODEL_ERRORS:
            raise RuntimeError("Gemma request failed during RAG processing: " + MODEL_ERRORS[0])

        print("=" * 55)
        print("[PASS] PDF PROCESSING COMPLETED")
        print("Output:", PARSED_DIR)
        print("=" * 55)

    finally:

        await light_rag.finalize_storages()


if __name__ == "__main__":

    asyncio.run(main())
