
import os
import asyncio
import inspect
import json
import copy
from weakref import WeakKeyDictionary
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
from lightrag.llm.openai import (
    openai_complete_if_cache as _original_openai_complete
)

async def openai_complete_if_cache(*args, **kwargs):
    instruction = (
        "Be concise and factual. Avoid repetition. "
        "Keep descriptions brief while preserving all "
        "important security facts, entities, relationships, "
        "identifiers and required output delimiters. "
        "Follow the requested output schema exactly. "
        "For entity and relationship extraction, use exactly "
        "the specified number of fields in each record. "
        "Never add extra fields, scores or separators. "
        "Include the required completion delimiter."
    )

    system_prompt = kwargs.get("system_prompt")

    if isinstance(system_prompt, str) and system_prompt:
        kwargs["system_prompt"] = system_prompt + "\n" + instruction

    requested = kwargs.get("max_tokens") or 2048
    kwargs["max_tokens"] = min(int(requested), 2048)

    import time
    start = time.perf_counter()
    messages = kwargs.get("messages") or []
    mode = "vision" if any(isinstance(m,dict) and isinstance(m.get("content"),list)
                           and any(isinstance(x,dict) and x.get("type")!="text" for x in m["content"])
                           for m in messages) else "text"

    try:
        if LLM_PROVIDER == "gemini":
            from vertex_client import rag_complete
            kwargs.pop("base_url", None)
            kwargs.pop("api_key", None)
            result = await rag_complete(*args, **kwargs)
        else:
            result = await _original_openai_complete(*args, **kwargs)

        elapsed = time.perf_counter() - start

        print(
            f"[PERFORMANCE] RAG {mode} request: "
            f"{elapsed:.2f}s | "
            f"Output characters: {len(result)}",
            flush=True
        )

        return result

    except Exception:
        print(
            f"[PERFORMANCE] Failed request after "
            f"{time.perf_counter()-start:.2f}s",
            flush=True
        )
        raise


from lightrag.utils import EmbeddingFunc
from openai import AsyncOpenAI


# In Vertex mode neither LM Studio nor its API key is required.
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "local").strip().lower()

if LLM_PROVIDER == "gemini":
    from vertex_client import model_for, embedding_model, embed_texts
    INFERENCE_MODEL = model_for()
    EMBEDDING_MODEL = embedding_model()
    INFERENCE_BASE_URL = None
    INFERENCE_API_KEY = None
    INFERENCE_EXTRA = {}

elif LLM_PROVIDER == "local":
    BASE_URL = os.environ["LLM_BASE_URL"]
    API_KEY = os.environ["LLM_API_KEY"]
    LLM_MODEL = os.environ["LLM_MODEL"]
    EMBEDDING_MODEL = os.environ["EMBEDDING_MODEL"]
    INFERENCE_MODEL = LLM_MODEL
    INFERENCE_BASE_URL = BASE_URL
    INFERENCE_API_KEY = API_KEY
    INFERENCE_EXTRA = {
        "extra_body": {"reasoning_effort": "none"}
    }

else:
    raise ValueError("Unsupported LLM provider: " + LLM_PROVIDER)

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
        INFERENCE_MODEL,
        prompt,
        system_prompt=system_prompt,
        history_messages=history_messages or [],
        base_url=INFERENCE_BASE_URL,
        api_key=INFERENCE_API_KEY,
        **kwargs
    , **INFERENCE_EXTRA)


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
            INFERENCE_MODEL,
            "",
            messages=messages,
            base_url=INFERENCE_BASE_URL,
            api_key=INFERENCE_API_KEY,
            **kwargs
        , **INFERENCE_EXTRA)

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
            INFERENCE_MODEL,
            "",
            messages=vision_messages,
            base_url=INFERENCE_BASE_URL,
            api_key=INFERENCE_API_KEY,
            **kwargs
        , **INFERENCE_EXTRA)

    return await _llm_model_func(
        prompt,
        system_prompt=system_prompt,
        history_messages=history_messages,
        **kwargs
    )


# Three text slots; a visual request takes all three. Stop after a model failure.

_model_lock = asyncio.Semaphore(3)
_admission_lock = asyncio.Lock()
MODEL_ERRORS = []

async def _guarded(func, *args, exclusive=False, **kwargs):
    acquired = 0
    try:
        async with _admission_lock:
            slots = 3 if exclusive and os.getenv("LLM_PROVIDER", "local").lower() != "gemini" else 1
            for _ in range(slots):
                await _model_lock.acquire()
                acquired += 1

        if MODEL_ERRORS:
            raise RuntimeError(
                "AI model circuit breaker: previous request failed"
            )

        result = await func(*args, **kwargs)

        if not isinstance(result, str) or not result.strip():
            raise RuntimeError("AI model returned an empty response")

        return result

    except Exception as error:
        MODEL_ERRORS.append(str(error))
        raise

    finally:
        for _ in range(acquired):
            _model_lock.release()

@wraps(_llm_model_func)
async def llm_model_func(*args, **kwargs):
    return await _guarded(
        _llm_model_func, *args, **kwargs
    )

def _contains_visual_input(args, kwargs):
    try:
        bound = inspect.signature(_vision_model_func).bind_partial(*args, **kwargs)
        arguments = bound.arguments
        if arguments.get("image_data"):
            return True
        messages = (arguments.get("messages") or []) + (arguments.get("history_messages") or [])
        for message in messages:
            if not isinstance(message, dict): return True
            content = message.get("content")
            if isinstance(content, str) or content is None: continue
            if not isinstance(content, list): return True
            if any(not isinstance(part, dict) or part.get("type") != "text" for part in content):
                return True
        return False
    except (TypeError, ValueError):
        return True

@wraps(_vision_model_func)
async def vision_model_func(*args, **kwargs):
    return await _guarded(
        _vision_model_func, *args,
        exclusive=_contains_visual_input(args, kwargs), **kwargs
    )

# Nomic embedding model
async def embedding_model_func(texts):
    import time
    start = time.perf_counter()
    if LLM_PROVIDER == "gemini":
        vectors = await asyncio.to_thread(embed_texts, list(texts))
        print(f"[PERFORMANCE] Vertex embeddings: {time.perf_counter()-start:.2f}s | {len(vectors)} vectors", flush=True)
        return np.asarray(vectors, dtype=np.float32).reshape((-1, 768))
    async with AsyncOpenAI(
        base_url=BASE_URL,
        api_key=API_KEY,
        timeout=180
    ) as client:

        response = await client.embeddings.create(
            model=EMBEDDING_MODEL,
            input=texts
        )

        print(f"[PERFORMANCE] Embedding batch: {time.perf_counter()-start:.2f}s | {len(response.data)} vectors", flush=True)
        return np.array([
            item.embedding
            for item in sorted(
                response.data,
                key=lambda item: item.index
            )
        ], dtype=np.float32)


# Batch only table text requests. The original table processor still builds
# each prompt, parses each response, and stores the original evidence.
class TablePromptBatcher:
    def __init__(self, caption, tokenizer):
        self.caption = caption
        self.tokenizer = tokenizer
        self.pending = []
        self.timer = None

    def token_count(self, text):
        try:
            return len(self.tokenizer.encode(text))
        except Exception:
            return len(text.encode("utf-8"))

    async def __call__(self, prompt, system_prompt=None, **kwargs):
        # Never batch unknown options, visual inputs, or large individual prompts.
        if kwargs or not isinstance(prompt, str) or not isinstance(system_prompt, str):
            return await self.caption(prompt, system_prompt=system_prompt, **kwargs)
        if self.token_count(prompt) + self.token_count(system_prompt) > 2400:
            return await self.caption(prompt, system_prompt=system_prompt)
        future = asyncio.get_running_loop().create_future()
        self.pending.append((prompt, system_prompt, future))
        if self.timer is None:
            self.timer = asyncio.create_task(self._flush())
        return await future

    @staticmethod
    def _decode(raw, count):
        raw = raw.strip()
        if raw.startswith("```json") and raw.endswith("```"):
            raw = raw[7:-3].strip()
        elif raw.startswith("```") and raw.endswith("```"):
            raw = raw[3:-3].strip()
        obj = json.loads(raw)
        rows = obj.get("results") if isinstance(obj, dict) else None
        if not isinstance(rows, list) or len(rows) != count:
            raise ValueError("Incorrect batch result count")
        result = {}
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("Invalid table result")
            key = row.get("id")
            if type(key) is not int or key not in range(1, count + 1) or key in result:
                raise ValueError("Missing, duplicate or unexpected table ID")
            value = row.get("response")
            if not isinstance(value, dict):
                raise ValueError("Invalid table response")
            entity = value.get("entity_info")
            if not isinstance(entity, dict) or any(not isinstance(entity.get(k), str) or not entity[k].strip() for k in ("entity_name", "entity_type", "summary")):
                raise ValueError("Invalid table entity")
            desc = value.get("detailed_description")
            if not isinstance(desc, str) or not desc.strip():
                raise ValueError("Missing table description")
            result[key] = json.dumps(value, ensure_ascii=False)
        return [result[i] for i in range(1, count+1)]

    async def _flush(self):
        await asyncio.sleep(0.05)
        pending, self.pending = self.pending, []
        self.timer = None
        pending = [item for item in pending if not item[2].cancelled()]
        # Limit each batch to two tables and a conservative input budget.
        while pending:
            first = pending.pop(0)
            group = [first]
            if pending and pending[0][1] == first[1]:
                second = pending[0]
                if self.token_count(first[0]) + self.token_count(second[0]) + self.token_count(first[1]) <= 2400:
                    group.append(pending.pop(0))
            await self._deliver(group)

    async def _deliver(self, group):
        try:
            if len(group) == 1:
                values = [await self.caption(group[0][0], system_prompt=group[0][1])]
            else:
                prompt = json.dumps({"tables": [{"id": i, "task": item[0]} for i, item in enumerate(group, 1)]}, ensure_ascii=False)
                system = group[0][1] + (
                    "\nProcess each supplied table task independently. Do not mix evidence. "
                    "The outer response must be one JSON object with a results array; "
                    "each entry has integer id and response (the complete JSON object requested by that table task). "
                    "Preserve all security facts, identifiers, numbers and context. No markdown."
                )
                if self.token_count(prompt) + self.token_count(system) > 2800:
                    for item in group:
                        await self._deliver([item])
                    return
                print(f"[PERFORMANCE] Table description batch: {len(group)} tables", flush=True)
                raw = await self.caption(prompt, system_prompt=system)
                try:
                    values = self._decode(raw, len(group))
                except (ValueError, TypeError, AttributeError):
                    print("[RETRY] Invalid table batch; using original individual requests", flush=True)
                    values = []
                    for item in group:
                        values.append(await self.caption(item[0], system_prompt=item[1]))
            for item, value in zip(group, values):
                if not item[2].done():
                    item[2].set_result(value)
        except BaseException as exc:
            for item in group:
                if not item[2].done():
                    if isinstance(exc, asyncio.CancelledError):
                        item[2].cancel()
                    else:
                        item[2].set_exception(exc)
            if isinstance(exc, asyncio.CancelledError):
                raise


def install_table_batching():
    # Runtime adapter only: never edit site-packages. One adapter per processor.
    from raganything.modalprocessors import TableModalProcessor
    original = TableModalProcessor.generate_description_only
    if getattr(original, "_risk_table_batching", False):
        return
    batchers = WeakKeyDictionary()

    @wraps(original)
    async def generate(self, *args, **kwargs):
        if self not in batchers:
            batchers[self] = TablePromptBatcher(self.modal_caption_func, getattr(self.lightrag, "tokenizer", None))
        # Shallow copy avoids mutating the shared processor during concurrent calls.
        proxy = copy.copy(self)
        proxy.modal_caption_func = batchers[self]
        return await original(proxy, *args, **kwargs)

    generate._risk_table_batching = True
    TableModalProcessor.generate_description_only = generate


# Create RAG-Anything instance
async def create_rag():

    if "model_name" not in inspect.signature(EmbeddingFunc).parameters:
        raise RuntimeError("Installed EmbeddingFunc does not support model_name; check LightRAG version")

    rag_mode = os.getenv("RISK_RAG_MODE", "legacy")
    if rag_mode not in ("legacy", "packed"):
        raise ValueError("Unsupported RAG extraction mode")
    image_mode = "parallel" if os.getenv("LLM_PROVIDER", "local").lower() == "gemini" else "exclusive"
    print(f"[CONFIG] RAG mode={rag_mode}; text workers=3; modal workers=3; images {image_mode}", flush=True)
    if rag_mode == "packed":
        install_table_batching()
    config = RAGAnythingConfig(
        max_parallel_modal_items=3,
        max_context_tokens=600,
        multimodal_kg_extraction_mode=rag_mode,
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
        graph_storage="NetworkXStorage",
        doc_status_storage="JsonDocStatusStorage",

        llm_model_func=llm_model_func,

        embedding_func=EmbeddingFunc(
            embedding_dim=768,
            max_token_size=2048 if LLM_PROVIDER == "gemini" else 8192,
            model_name=EMBEDDING_MODEL,
            func=embedding_model_func
        ),

        llm_model_max_async=3,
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
        print("LLM provider:", LLM_PROVIDER)
        print("LLM:", INFERENCE_MODEL)
        print("Embedding:", EMBEDDING_MODEL)
        print("Vector database: Qdrant")
        print("Internal graph storage: local NetworkX (no separate database)")
        print(f"Workspace: {RAG_WORKSPACE}")
        print("\nRAG INITIALIZATION SUCCESSFUL")

    finally:
        await light_rag.finalize_storages()


if __name__ == "__main__":
    asyncio.run(main())
