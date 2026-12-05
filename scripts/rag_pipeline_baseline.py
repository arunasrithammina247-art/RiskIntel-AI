
import os
import asyncio
import inspect
from functools import wraps
import numpy as np
from pathlib import Path
from dotenv import load_dotenv
from pipeline_config import RAG_WORKING_DIR, RAG_WORKSPACE

# Load configuration
ROOT = Path(__file__).resolve().parents[1]
load_dotenv(
    ROOT / ".env",
    override=False,
    interpolate=False
)

os.environ["WORKSPACE"] = RAG_WORKSPACE

from raganything import RAGAnything, RAGAnythingConfig
from lightrag import LightRAG
from lightrag.llm.openai import openai_complete_if_cache
from lightrag.utils import EmbeddingFunc
from openai import AsyncOpenAI


BASE_URL = os.environ["LLM_BASE_URL"]
API_KEY = os.environ["LLM_API_KEY"]
LLM_MODEL = os.environ["LLM_MODEL"]
EMBEDDING_MODEL = os.environ["EMBEDDING_MODEL"]

WORKING_DIR = RAG_WORKING_DIR
WORKING_DIR.mkdir(parents=True, exist_ok=True)


# Gemma 4 language model
async def _llm_model_func(
    prompt,
    system_prompt=None,
    history_messages=None,
    **kwargs
):
    return await openai_complete_if_cache(
        LLM_MODEL,
        prompt,
        system_prompt=system_prompt,
        history_messages=history_messages or [],
        base_url=BASE_URL,
        api_key=API_KEY,
        **kwargs
    )


# Gemma 4 vision model
async def _vision_model_func(
    prompt,
    system_prompt=None,
    history_messages=None,
    image_data=None,
    messages=None,
    **kwargs
):
    if messages:
        return await openai_complete_if_cache(
            LLM_MODEL,
            "",
            messages=messages,
            base_url=BASE_URL,
            api_key=API_KEY,
            **kwargs
        )

    if image_data:
        content = [
            {
                "type": "text",
                "text": prompt
            },
            {
                "type": "image_url",
                "image_url": {
                    "url": (
                        "data:image/jpeg;base64,"
                        + image_data
                    )
                }
            }
        ]

        vision_messages = []

        if system_prompt:
            vision_messages.append({
                "role": "system",
                "content": system_prompt
            })

        vision_messages.extend(history_messages or [])
        vision_messages.append({
            "role": "user",
            "content": content
        })

        return await openai_complete_if_cache(
            LLM_MODEL,
            "",
            messages=vision_messages,
            base_url=BASE_URL,
            api_key=API_KEY,
            **kwargs
        )

    return await _llm_model_func(
        prompt,
        system_prompt=system_prompt,
        history_messages=history_messages,
        **kwargs
    )


# Share one generation slot between text and image calls. Stop issuing requests after a failure.
_model_lock = asyncio.Semaphore(1)
MODEL_ERRORS = []

async def _guarded(func, *args, **kwargs):
    async with _model_lock:
        if MODEL_ERRORS:
            raise RuntimeError("Gemma circuit breaker: previous request failed")
        try:
            return await func(*args, **kwargs)
        except Exception as error:
            MODEL_ERRORS.append(str(error))
            raise

@wraps(_llm_model_func)
async def llm_model_func(*args, **kwargs):
    return await _guarded(_llm_model_func, *args, **kwargs)

@wraps(_vision_model_func)
async def vision_model_func(*args, **kwargs):
    return await _guarded(_vision_model_func, *args, **kwargs)

# Nomic embedding model
async def embedding_model_func(texts):
    async with AsyncOpenAI(
        base_url=BASE_URL,
        api_key=API_KEY,
        timeout=180
    ) as client:

        response = await client.embeddings.create(
            model=EMBEDDING_MODEL,
            input=texts
        )

        return np.array([
            item.embedding
            for item in sorted(
                response.data,
                key=lambda item: item.index
            )
        ], dtype=np.float32)


# Create RAG-Anything instance
async def create_rag():

    if "model_name" not in inspect.signature(EmbeddingFunc).parameters:
        raise RuntimeError("Installed EmbeddingFunc does not support model_name; check LightRAG version")

    config = RAGAnythingConfig(
        max_parallel_modal_items=1,
        max_context_tokens=1000,
        multimodal_kg_extraction_mode="packed",
        working_dir=str(WORKING_DIR),
        parser="mineru",
        parse_method="auto",
        enable_image_processing=True,
        enable_table_processing=True,
        enable_equation_processing=False
    )

    light_rag = LightRAG(
        working_dir=str(WORKING_DIR),
        workspace=RAG_WORKSPACE,

        kv_storage="JsonKVStorage",
        vector_storage="QdrantVectorDBStorage",
        graph_storage="Neo4JStorage",
        doc_status_storage="JsonDocStatusStorage",

        llm_model_func=llm_model_func,

        embedding_func=EmbeddingFunc(
            embedding_dim=768,
            max_token_size=8192,
            model_name=EMBEDDING_MODEL,
            func=embedding_model_func
        ),

        llm_model_max_async=1,
        default_llm_timeout=900,
        entity_extract_max_gleaning=0,
        embedding_func_max_async=1,
        chunk_token_size=1200,
        chunk_overlap_token_size=100
    )

    await light_rag.initialize_storages()

    rag = RAGAnything(
        lightrag=light_rag,
        config=config,
        llm_model_func=llm_model_func,
        vision_model_func=vision_model_func,
        embedding_func=light_rag.embedding_func
    )

    return rag, light_rag


# Test initialization
async def main():

    print("Initializing RAG-Anything...")

    rag, light_rag = await create_rag()

    try:
        print("[PASS] LightRAG storage initialized")
        print("[PASS] RAG-Anything instance created")

        print("\nCONFIGURATION")
        print("LLM:", LLM_MODEL)
        print("Embedding:", EMBEDDING_MODEL)
        print("Vector database: Qdrant")
        print("Graph database: Neo4j")
        print(f"Workspace: {RAG_WORKSPACE}")
        print("\nRAG INITIALIZATION SUCCESSFUL")

    finally:
        await light_rag.finalize_storages()


if __name__ == "__main__":
    asyncio.run(main())
