"""Vertex AI REST adapter for RiskIntel. Uses ADC, never a static API key.
Only the OpenAI-style completion subset used by this pipeline is implemented.
"""
import asyncio
import base64
import hashlib
import json
import math
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace as NS

_LOCAL = threading.local()
_SCOPE = 'https://www.googleapis.com/auth/cloud-platform'


def model_for(stage='default'):
    default = os.getenv('GEMINI_MODEL', 'gemini-3.5-flash-lite')
    if stage in ('priority', 'assessment'):
        return os.getenv('GEMINI_PRIORITY_MODEL', 'gemini-3.5-flash')
    return default


def embedding_model():
    return os.getenv('VERTEX_EMBEDDING_MODEL', 'gemini-embedding-001')


def setting(key):
    value = os.getenv(key, '').strip()
    if not value:
        raise RuntimeError(f'Set {key} explicitly before using Vertex AI')
    if not re.fullmatch(r'[a-zA-Z0-9_-]+', value):
        raise ValueError(f'Invalid {key}')
    return value


def endpoint(model, method, *, embedding=False):
    project = setting('VERTEX_PROJECT')
    location = setting('VERTEX_EMBEDDING_LOCATION' if embedding else 'VERTEX_LOCATION')
    if not re.fullmatch(r'[a-zA-Z0-9_.-]+', model):
        raise ValueError('Invalid Vertex model identifier')
    host = 'aiplatform.googleapis.com' if location == 'global' else f'{location}-aiplatform.googleapis.com'
    return f'https://{host}/v1/projects/{project}/locations/{location}/publishers/google/models/{model}:{method}'


def _session():
    if not hasattr(_LOCAL, 'session'):
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
        credentials, _ = google.auth.default(scopes=[_SCOPE])
        _LOCAL.session = AuthorizedSession(credentials)
    return _LOCAL.session


def _post(url, payload, timeout=180):
    import requests
    for attempt in range(3):
        try:
            response = _session().post(url, json=payload, timeout=(15, timeout))
        except (requests.ConnectionError, requests.Timeout):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
            continue
        if response.status_code in (429, 500, 502, 503, 504) and attempt < 2:
            response.close()
            time.sleep(2 ** attempt)
            continue
        if not response.ok:
            # Do not print prompts, report content, tokens or credentials in logs.
            status = ''
            try:
                status = response.json().get('error', {}).get('status', '')
            except ValueError:
                pass
            raise RuntimeError(f'Vertex AI HTTP {response.status_code} {status}; check model, region, quota and IAM')
        return response.json()
    raise RuntimeError('Vertex request failed')


def _parts(content):
    if isinstance(content, str):
        return [{'text': content}] if content else []
    if not isinstance(content, list):
        raise ValueError('Unsupported message content')
    parts = []
    for item in content:
        if item.get('type') == 'text':
            if item.get('text'):
                parts.append({'text': item['text']})
        elif item.get('type') == 'image_url':
            url = item['image_url']['url']
            match = re.fullmatch(r'data:(image/(?:jpeg|png|webp|gif));base64,(.+)', url, re.S)
            if not match:
                raise ValueError('Only inline base64 images are supported by this adapter')
            base64.b64decode(match[2], validate=True)
            parts.append({'inlineData': {'mimeType': match[1], 'data': match[2]}})
        else:
            raise ValueError('Unsupported multimodal content type')
    return parts


def _payload(model, messages, *, max_tokens=4096, temperature=None, json_mode=False, stop=None):
    contents, system = [], []
    for msg in messages:
        role = msg['role']
        parts = _parts(msg.get('content', ''))
        if not parts:
            continue
        if role in ('system', 'developer'):
            if any('text' not in part for part in parts):
                raise ValueError('System instructions must be text')
            system.extend(parts)
        elif role in ('user', 'assistant', 'model'):
            role = 'model' if role in ('assistant', 'model') else 'user'
            if contents and contents[-1]['role'] == role:
                contents[-1]['parts'].extend(parts)
            else:
                contents.append({'role': role, 'parts': parts})
        else:
            raise ValueError(f'Unsupported message role: {role}')
    if not contents:
        raise ValueError('Empty generation request')
    config = {'maxOutputTokens': int(max_tokens)}
    if temperature is not None:
        config['temperature'] = float(temperature)
    if model == 'gemini-3.5-flash-lite':
        config['thinkingConfig'] = {'thinkingLevel': 'MINIMAL'}
    elif model == 'gemini-3.5-flash':
        # Allow room for reasoning and the original requested answer budget.
        config['thinkingConfig'] = {'thinkingLevel': 'LOW'}
        config['maxOutputTokens'] += 4096
    if json_mode:
        config['responseMimeType'] = 'application/json'
    if stop:
        config['stopSequences'] = [stop] if isinstance(stop, str) else list(stop)
    body = {'contents': contents, 'generationConfig': config}
    if system:
        body['systemInstruction'] = {'parts': system}
    return body


def _completion(model, messages, *, max_tokens=4096, temperature=None, json_mode=False, stop=None):
    body = _payload(model, messages, max_tokens=max_tokens, temperature=temperature, json_mode=json_mode, stop=stop)
    data = _post(endpoint(model, 'generateContent'), body, timeout=240)
    candidates = data.get('candidates', [])
    if not candidates:
        raise RuntimeError('Vertex AI returned no candidate (possibly blocked by safety settings)')
    candidate = candidates[0]
    reason = candidate.get('finishReason', '')
    if reason not in ('STOP', 'MAX_TOKENS'):
        raise RuntimeError(f'Vertex AI response not completed: {reason or "UNKNOWN"}')
    text = ''.join(part.get('text', '') for part in candidate.get('content', {}).get('parts', []) if not part.get('thought'))
    if not text.strip() and reason != 'MAX_TOKENS':
        raise RuntimeError('Vertex AI returned empty text')
    usage = data.get('usageMetadata', {})
    return NS(choices=[NS(message=NS(content=text), finish_reason='length' if reason == 'MAX_TOKENS' else 'stop')],
              usage=NS(prompt_tokens=usage.get('promptTokenCount'), completion_tokens=usage.get('candidatesTokenCount'),
                       total_tokens=usage.get('totalTokenCount'), completion_tokens_details=NS(reasoning_tokens=usage.get('thoughtsTokenCount'))))


class VertexClient:
    """Drop-in client for the pipeline's synchronous JSON completion calls."""
    def __init__(self):
        self.chat = NS(completions=NS(create=self.create))

    def create(self, *, model, messages, temperature=None, max_tokens=4096, **kwargs):
        # The active extraction, discovery, enrichment and scoring calls expect JSON.
        response_format = kwargs.pop('response_format', None)
        if response_format not in (None, {'type': 'json_object'}, {'type': 'text'}):
            raise ValueError('Unsupported response_format in Vertex adapter')
        stop = kwargs.pop('stop', None)
        if kwargs:
            raise ValueError('Unsupported completion parameters: ' + ', '.join(sorted(kwargs)))
        return _completion(model, messages, max_tokens=max_tokens, temperature=temperature,
                           json_mode=response_format != {'type': 'text'}, stop=stop)


async def rag_complete(model, prompt, *, system_prompt=None, history_messages=None, messages=None, max_tokens=2048, **kwargs):
    # LightRAG passes housekeeping kwargs such as hashing_kv, keyword_extraction and
    # cache metadata; these are not Vertex request fields. LightRAG owns its cache.
    if kwargs.get('stream'):
        raise ValueError('Streaming is not supported by the Vertex RAG adapter')
    if messages:
        request_messages = list(messages)
        if system_prompt and not any(m.get('role') == 'system' for m in request_messages):
            request_messages.insert(0, {'role': 'system', 'content': system_prompt})
    else:
        request_messages = ([{'role': 'system', 'content': system_prompt}] if system_prompt else [])
        request_messages.extend(history_messages or [])
        request_messages.append({'role': 'user', 'content': prompt})
    response_format = kwargs.get('response_format')
    if response_format not in (None, {'type': 'json_object'}, {'type': 'text'}):
        raise ValueError('Unsupported RAG response_format in Vertex adapter')
    result = await asyncio.to_thread(_completion, model, request_messages,
        max_tokens=max_tokens, temperature=kwargs.get('temperature'),
        json_mode=bool(kwargs.get('keyword_extraction') or response_format == {'type': 'json_object'}), stop=kwargs.get('stop'))
    if result.choices[0].finish_reason == 'length':
        raise ValueError('Vertex RAG response truncated; increase RAG output limit or reduce prompt size')
    return result.choices[0].message.content


def _embed_batch(model, texts):
    data = _post(endpoint(model, 'predict', embedding=True), {
        'instances': [{'content': text, 'task_type': 'SEMANTIC_SIMILARITY'} for text in texts],
        'parameters': {'outputDimensionality': 768, 'autoTruncate': False}
    }, timeout=90)
    predictions = data.get('predictions', [])
    if len(predictions) != len(texts):
        raise ValueError('Vertex embedding response count mismatch')
    vectors = []
    for prediction in predictions:
        e = prediction['embeddings']
        if e.get('statistics', {}).get('truncated'):
            raise ValueError('Embedding input truncated')
        values = e['values']
        if len(values) != 768 or not all(math.isfinite(x) for x in values):
            raise ValueError('Expected a finite 768-dimensional vector')
        norm = math.sqrt(sum(x*x for x in values))
        if norm == 0:
            raise ValueError('Zero embedding vector')
        vectors.append([x / norm for x in values])
    return vectors


def embed_texts(texts):
    model = embedding_model()
    if model not in ('gemini-embedding-001', 'text-embedding-005'):
        raise ValueError('Use a tested Vertex embedding model')
    if not texts:
        return []
    # Gemini 001 accepts one input per API call; 005 supports batches.
    size = 1 if model == 'gemini-embedding-001' else 5
    batches = [list(texts[i:i+size]) for i in range(0, len(texts), size)]
    with ThreadPoolExecutor(max_workers=min(3, len(batches))) as pool:
        results = pool.map(lambda batch: _embed_batch(model, batch), batches)
        return [vector for batch in results for vector in batch]


def cache_identity():
    return json.dumps({'adapter_sha256': hashlib.sha256(open(__file__, 'rb').read()).hexdigest(),
        'default': model_for(), 'priority': model_for('priority'), 'embedding': embedding_model(),
        'project': setting('VERTEX_PROJECT'), 'generation_location': setting('VERTEX_LOCATION'),
        'embedding_location': setting('VERTEX_EMBEDDING_LOCATION'), 'dimension': 768}, sort_keys=True)
