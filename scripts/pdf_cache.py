"""Local single-user cache and atomic checkpoint helpers."""
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = ROOT / 'outputs' / 'cache'
REPORTS = ROOT / 'outputs' / 'reports'
CACHE_VERSION = 'v4-optional-search-local-graph'
MAX_AGE = 24 * 3600

def calculate_pdf_hash(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf-8')

        # WINDOWS_ATOMIC_RETRY
        import time

        for attempt in range(10):
            try:
                os.replace(temp, path)
                break
            except OSError as error:
                retryable = (
                    isinstance(error, PermissionError)
                    or getattr(error, "winerror", None) in (5, 32, 33)
                )

                if not retryable or attempt == 9:
                    raise

                delay = min(0.25 * (2 ** attempt), 2.0)

                print(
                    f"[RETRY] Cache file locked; attempt {attempt + 1}/10",
                    flush=True
                )

                time.sleep(delay)
    finally:
        temp.unlink(missing_ok=True)

# Stable identity and stage fingerprints are deliberately separate. A backup,
# UI change, or downstream change must not change the identity of an analysis.
STAGES = ('rag', 'extraction', 'enrichment', 'priority', 'pdf')
STAGE_FILES = {
    'rag': ('scripts/rag_pipeline.py', 'scripts/process_pdf.py', 'scripts/index_structured.py'),
    'extraction': ('scripts/process_structured.py', 'scripts/extract_vulnerabilities.py', 'scripts/validate_extraction.py',
                   'scripts/finalize_extraction.py', 'scripts/finding_groups.py', 'scripts/universal_discovery.py', 'prompts/discovery_prompt.py', 'prompts/extraction_prompt.py'),
    'enrichment': ('scripts/assessment_standards.py', 'prompts/assessment_standards_prompt.py', 'scripts/enrich_vulnerabilities.py', 'scripts/searxng_client.py',
                   'scripts/postgres_storage.py', 'scripts/validate_extraction.py',
                   'prompts/summary_prompt.py', 'prompts/enrichment_prompt.py'),
    'priority': ('scripts/prioritize_vulnerabilities.py', 'scripts/risk_scoring.py',
                 'scripts/postgres_storage.py', 'prompts/prioritization_prompt.py'),
    'pdf': ('scripts/generate_report.py',),
}
STAGE_OUTPUTS = {
    # Parsed directories and RAG storage are preserved by the RAG attempt logic.
    'rag': (),
    'extraction': ('extraction_pages.json', 'vulnerabilities.json', 'vulnerabilities_partial.json',
                   'vulnerabilities_retry.json', 'vulnerabilities_retry_partial.json', 'extraction_findings.json', 'discovery_manifest.json', 'structured_index.json'),
    'enrichment': ('enrichment_progress.json', 'enriched_vulnerabilities.json',
                   'enriched_vulnerabilities_partial.json'),
    'priority': ('raw_prioritization.json', 'final_priorities.json'),
    'pdf': ('final_priorities.pdf',),
}

def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()

def get_cache_key(pdf_path, business_context='', rag_mode='legacy'):
    if rag_mode not in ('legacy', 'packed'):
        raise ValueError('Unknown RAG mode')
    return _digest([CACHE_VERSION, calculate_pdf_hash(pdf_path), business_context.strip(), rag_mode])

def get_stage_fingerprints(rag_mode='legacy'):
    from dotenv import dotenv_values
    config = dict(dotenv_values(ROOT / '.env', interpolate=False))
    config.update(os.environ)
    llm = ('LLM_MODEL', 'LLM_BASE_URL', 'RISK_MODEL_PROFILE')
    database = ('POSTGRES_HOST', 'POSTGRES_PORT', 'POSTGRES_DB', 'POSTGRES_USER')
    search = ('SEARXNG_URL', 'SEARXNG_BASE_URL', 'SEARXNG_MAX_RESULTS', 'SEARXNG_TIMEOUT')
    rag = llm + ('EMBEDDING_MODEL', 'EMBEDDING_DIM', 'RAG_PARSER', 'QDRANT_URL')
    rag += tuple(sorted(k for k in config if k.startswith(('LIGHTRAG_', 'RAGANYTHING_', 'MINERU_'))))
    fields = {'rag': rag, 'extraction': llm, 'enrichment': llm + database + search,
              'priority': llm + database, 'pdf': ()}
    shared = ('scripts/pipeline_config.py', 'uv.lock', 'pyproject.toml')
    fingerprints = {}
    for stage in STAGES:
        files = [(name, calculate_pdf_hash(ROOT/name) if (ROOT/name).is_file() else None)
                 for name in (*shared, *STAGE_FILES[stage])]
        # Persist only the digest, not model server addresses or config values.
        data = [CACHE_VERSION, stage, files, [(k, config.get(k)) for k in fields[stage]]]
        if stage == 'rag': data.append(rag_mode)
        fingerprints[stage] = _digest(data)
    return fingerprints


def finish_invalidation(p, manifest):
    """Resume an interrupted archive operation before any stage is reused."""
    pending = manifest.get('pending_invalidation')
    if not pending: return
    archive = (p/pending['archive']).resolve()
    if not archive.is_relative_to(p.resolve()) or archive.parent != (p/'history').resolve():
        raise ValueError('Invalid checkpoint archive path')
    archive.mkdir(parents=True, exist_ok=True)
    allowed = {name for names in STAGE_OUTPUTS.values() for name in names}
    for name in pending['files']:
        if name not in allowed: raise ValueError('Unexpected archived artifact')
        source, target = p/name, archive/name
        if source.exists():
            if target.exists(): raise ValueError('Conflicting checkpoint archive; manual review required')
            source.replace(target)
    manifest.pop('pending_invalidation')
    save_run(manifest['key'], p, manifest)


def refresh_stage_fingerprints(p, manifest, fingerprints, now=None):
    """Invalidate the changed stage and its dependants, retaining earlier work.

    Journal the invalidation before moving any files. Old results stay in history;
    stale page/enrichment checkpoints cannot accidentally feed a new stage.
    """
    finish_invalidation(p, manifest)
    for stage in manifest['stages']:
        if stage not in STAGES: raise ValueError('Unknown checkpoint stage')
        verify_stage(p, manifest, stage)
    old = manifest.get('fingerprints')
    if not isinstance(old, dict) or set(old) != set(STAGES):
        raise ValueError('Missing stage provenance; legacy results are view-only')
    changed = [i for i, stage in enumerate(STAGES) if old[stage] != fingerprints[stage]]
    now = time.time() if now is None else now
    # Expire external intelligence only, not the already parsed report or graph.
    if 'enrichment' in manifest['stages'] and now - manifest.get('enrichment_at', 0) > MAX_AGE:
        changed.append(STAGES.index('enrichment'))
    elif 'enrichment' not in manifest['stages'] and (p/'enrichment_progress.json').exists():
        if now - manifest.get('enrichment_started_at', 0) > MAX_AGE:
            changed.append(STAGES.index('enrichment'))
    if not changed: return
    affected = STAGES[min(changed):]
    archive_rel = 'history/' + time.strftime('%Y%m%d_%H%M%S') + '_' + uuid.uuid4().hex[:8]
    archive = p/archive_rel
    archive.mkdir(parents=True, exist_ok=False)
    atomic_json(archive/'previous_checkpoint.json', manifest)
    for stage in affected: manifest['stages'].pop(stage, None)
    if 'enrichment' in affected:
        manifest.pop('enrichment_at', None)
        manifest.pop('enrichment_started_at', None)
    manifest['fingerprints'] = fingerprints
    manifest['status'] = 'interrupted'
    manifest['pending_invalidation'] = {'archive': archive_rel,
        'files': [name for stage in affected for name in STAGE_OUTPUTS[stage]]}
    save_run(manifest['key'], p, manifest)
    finish_invalidation(p, manifest)
    print('[CACHE] Refreshing stages: ' + ', '.join(affected), flush=True)


def ids(data, field):
    rows = data[field]
    values = [int(x['index_number']) for x in rows]
    if not values or min(values) <= 0 or len(set(values)) != len(values) or data['total_vulnerabilities'] != len(values):
        raise ValueError('Invalid finding IDs or count')
    return sorted(values)

def validate_cached_results(output_dir):
    try:
        p = Path(output_dir)
        x = read_json(p/'vulnerabilities.json')
        e = read_json(p/'enriched_vulnerabilities.json')
        f = read_json(p/'final_priorities.json')
        progress = read_json(p/'enrichment_progress.json')
        expected = ids(x, 'vulnerabilities')
        if x.get('failed_pages') or progress.get('failed_records') or progress.get('enriched_count') != len(expected) or ids(e,'vulnerabilities') != expected or ids(f,'priorities') != expected or ids(progress,'vulnerabilities') != expected or progress['document_id'] != f['document_id']:
            return False
        if sorted(int(i['rank']) for i in f['priorities']) != list(range(1,len(expected)+1)):
            return False
        with (p/'final_priorities.pdf').open('rb') as file:
            return file.read(5) == b'%PDF-'
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False

@contextmanager
def cache_lock(key):
    # OS releases lock even when process crashes. Keep lock file (never unlink it).
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with (CACHE_DIR / (key+'.lock')).open('a+b') as f:
        f.seek(0,2)
        if f.tell() == 0:
            f.write(b'0'); f.flush()
        f.seek(0)
        if os.name == 'nt':
            import msvcrt
            try: msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as e: raise RuntimeError('This PDF/context is already being analyzed') from e
        else:
            import fcntl
            try: fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e: raise RuntimeError('This PDF/context is already being analyzed') from e
        try: yield
        finally:
            f.seek(0)
            if os.name == 'nt': msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else: fcntl.flock(f, fcntl.LOCK_UN)

def load_run(key):
    pointer = CACHE_DIR / (key+'.json')
    if not pointer.exists(): return None
    data = read_json(pointer)
    p = Path(data['output_dir']).resolve()
    if p.parent != REPORTS.resolve() or not p.name.startswith('report_'):
        raise ValueError('Invalid cached report directory')
    manifest = read_json(p/'checkpoint.json')
    if manifest['key'] != key: raise ValueError('Checkpoint key mismatch')
    return p, manifest

def save_run(key, p, manifest):
    atomic_json(p/'checkpoint.json', manifest)
    atomic_json(CACHE_DIR/(key+'.json'), {'output_dir':str(p)})

def verify_stage(p, manifest, stage):
    entries = manifest.get('stages', {}).get(stage)
    if entries is None: return False
    if not isinstance(entries, dict) or not entries: raise ValueError('Empty or invalid stage checkpoint')
    for name, digest in entries.items():
        path = (p/name).resolve()
        if not path.is_relative_to(p.resolve()) or not path.is_file() or calculate_pdf_hash(path) != digest:
            raise ValueError(f'Checkpoint damaged: {stage}/{name}. Use --fresh to start a new run.')
    return True

def mark_stage(p, manifest, stage, files):
    entries = {str(f.relative_to(p)): calculate_pdf_hash(f) for f in files}
    if not entries: raise ValueError('No stage outputs')
    manifest['stages'][stage] = entries
    save_run(manifest['key'], p, manifest)
