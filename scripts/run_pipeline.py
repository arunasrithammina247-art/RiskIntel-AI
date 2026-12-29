"""Run or resume a validated report. Existing legacy reports are not modified."""
import os
import sys
import uuid
import time
import shutil
import argparse
import hashlib
import subprocess
from pathlib import Path
from pdf_cache import (ROOT, REPORTS, STAGES, get_cache_key, get_stage_fingerprints, refresh_stage_fingerprints, calculate_pdf_hash,
    read_json, ids, cache_lock, load_run, save_run, verify_stage, mark_stage, validate_cached_results)

SCRIPTS = ROOT / 'scripts'

def run_stage(script, env):
    print(f'\nRUNNING: {script}', flush=True)
    start = time.monotonic()
    subprocess.run([sys.executable, '-u', str(SCRIPTS/script)], cwd=str(ROOT), env=env, check=True)
    print(f'[PASS] {script} ({time.monotonic()-start:.1f} seconds)', flush=True)

def run_pipeline(pdf_path, business_context='', fresh=False, rag_mode='legacy'):
    pdf_path = Path(pdf_path).resolve()
    # STRUCTURED_INPUT_SUPPORT
    if not pdf_path.is_file() or pdf_path.suffix.lower() not in ('.pdf', '.json', '.xlsx', '.xls'):
        raise ValueError('Select an existing PDF, JSON or Excel report')

    structured = pdf_path.suffix.lower() != '.pdf'
    business_context = business_context.strip()
    key = get_cache_key(pdf_path, business_context, rag_mode)

    provider = os.getenv("LLM_PROVIDER", "local").strip().lower()

    if provider == "gemini":
        from vertex_client import cache_identity
        key = hashlib.sha256(
            f"{key}|vertex|{cache_identity()}".encode("utf-8")
        ).hexdigest()
    elif provider != "local":
        raise ValueError("Unsupported inference provider")
    fingerprints = get_stage_fingerprints(rag_mode)
    with cache_lock("pipeline"):
        # One local model server is shared by all reports.
        existing = None if fresh else load_run(key)
        if existing:
            p, m = existing
            source = (p/m['input']).resolve()
            if not source.is_relative_to((p/'input').resolve()) or calculate_pdf_hash(source) != calculate_pdf_hash(pdf_path): raise ValueError('Saved input mismatch')
            refresh_stage_fingerprints(p, m, fingerprints)
            if m.get('status') == 'completed':
                if set(m['stages']) != set(STAGES) or not validate_cached_results(p): raise ValueError('Cached outputs invalid; use --fresh')
                print('[CACHE HIT] Validated existing report', flush=True)
                print(f'PIPELINE_OUTPUT_DIR={p}', flush=True)
                print('PIPELINE COMPLETED', flush=True)
                return p
            print('[RESUME] Reusing completed stages', flush=True)
        else:
            p = REPORTS/('report_'+uuid.uuid4().hex[:12])
            p.mkdir(parents=True, exist_ok=False)
            (p/'input').mkdir()
            source = p/'input'/pdf_path.name
            shutil.copy2(pdf_path, source)
            m = {'key':key,'input':str(source.relative_to(p)), 'status':'running','started_at':time.time(),'stages':{},'rag_attempt':0,'fingerprints':fingerprints,'rag_mode':rag_mode}
            save_run(key,p,m)
        print(f'PIPELINE_OUTPUT_DIR={p}', flush=True)
        env = os.environ.copy()
        env.update(RISK_PDF_PATH=str(p/m['input']), RISK_OUTPUT_DIR=str(p), RISK_BUSINESS_CONTEXT=business_context, PYTHONUNBUFFERED='1', PYTHONIOENCODING='utf-8', RISK_RAG_MODE=rag_mode)
        m['status']='running'; save_run(key,p,m)
        workspace = f'{p.name}_a{max(1,m["rag_attempt"])}'
        env.update(RISK_WORKSPACE=workspace, WORKSPACE=workspace, RISK_RAG_DIR=str(p/f'rag_storage_{max(1,m["rag_attempt"])}'))
        try:
            if structured and not verify_stage(p,m,'rag'):
                marker_file = p / 'structured_input.json'

                from pdf_cache import atomic_json

                atomic_json(marker_file, {
                    'source_format': pdf_path.suffix.lower(),
                    'source_hash': calculate_pdf_hash(pdf_path),
                    'pdf_parsing_required': False
                })

                mark_stage(p,m,'rag',[marker_file])

                print('[SKIP] PDF parsing not required', flush=True)

            if not verify_stage(p,m,'rag'):
                # Never resume a possibly contaminated graph. Preserve previous attempts.
                m['rag_attempt'] += 1
                save_run(key,p,m)
                workspace = f'{p.name}_a{m["rag_attempt"]}'
                env.update(RISK_WORKSPACE=workspace, WORKSPACE=workspace, RISK_RAG_DIR=str(p/f'rag_storage_{m["rag_attempt"]}'))
                parsed = p/'parsed'
                if parsed.exists(): parsed.rename(p/f'parsed_abandoned_{m["rag_attempt"]}')
                run_stage('process_pdf.py',env)
                files = list(parsed.rglob('*content_list.json'))
                if len(files)!=1 or not isinstance(read_json(files[0]),list) or not read_json(files[0]): raise ValueError('Parsed report missing or invalid')
                mark_stage(p,m,'rag',[f for f in parsed.rglob('*') if f.is_file()])
            else: print('[SKIP] RAG already completed',flush=True)
            if structured and not verify_stage(p,m,'extraction'):

                run_stage('process_structured.py',env)

                x = read_json(p/'vulnerabilities.json')

                ids(x,'vulnerabilities')

                mark_stage(p,m,'extraction',[p/'vulnerabilities.json'])

                print('[PASS] Structured extraction completed', flush=True)

            if not verify_stage(p,m,'extraction'):
                # Page checkpoints allow extraction to resume without rerunning successful pages.
                try: run_stage('extract_vulnerabilities.py',env)
                except subprocess.CalledProcessError as error:
                    if error.returncode != 1 or not (p/'vulnerabilities_partial.json').exists(): raise
                    if not read_json(p/'vulnerabilities_partial.json').get('failed_pages'): raise
                    # Extractor already retries only failed pages on its next invocation.
                    try: run_stage('extract_vulnerabilities.py',{**env,'RISK_EXTRACTION_WORKERS':'1'})
                    except subprocess.CalledProcessError as retry_error:
                        if retry_error.returncode != 1 or not read_json(p/'vulnerabilities_partial.json').get('failed_pages'): raise
                        print('[REVIEW] Some pages failed; source metadata must prove full finding coverage',flush=True)
                run_stage('finalize_extraction.py',env)
                x=read_json(p/'vulnerabilities.json'); ids(x,'vulnerabilities')
                if x.get('failed_pages'): raise ValueError('Unresolved extraction pages')
                mark_stage(p,m,'extraction',[p/'vulnerabilities.json'])
            else: print('[SKIP] Extraction already completed',flush=True)

            # AUTOMATIC_STRUCTURED_INDEXING

            if structured:

                from pdf_cache import atomic_json

                index_file = p / "structured_index.json"

                source_hash = calculate_pdf_hash(
                    p / "vulnerabilities.json"
                )

                previous = (
                    read_json(index_file)
                    if index_file.exists()
                    else {}
                )

                if (
                    previous.get("status") == "indexed"
                    and previous.get("source_hash") == source_hash
                    and previous.get("workspace") == env["RISK_WORKSPACE"]
                    and previous.get("graph_storage") == "NetworkXStorage"
                ):

                    print(
                        "[SKIP] Structured knowledge already indexed",
                        flush=True
                    )

                else:

                    run_stage("index_structured.py", env)

                    metadata = read_json(index_file)

                    if metadata.get("status") != "indexed":
                        raise ValueError("Structured indexing incomplete")

                    metadata["source_hash"] = source_hash
                    metadata["graph_storage"] = "NetworkXStorage"

                    atomic_json(index_file, metadata)

                    print(
                        "[PASS] Structured knowledge indexing integrated",
                        flush=True
                    )

            expected=ids(read_json(p/'vulnerabilities.json'),'vulnerabilities')
            if not verify_stage(p,m,'enrichment'):
                m.setdefault('enrichment_started_at', time.time())
                save_run(key,p,m)
                run_stage('enrich_vulnerabilities.py',env)
                if ids(read_json(p/'enriched_vulnerabilities.json'),'vulnerabilities')!=expected: raise ValueError('Enrichment coverage mismatch')
                m['enrichment_at']=time.time()
                mark_stage(p,m,'enrichment',[p/'enriched_vulnerabilities.json',p/'enrichment_progress.json'])
            else: print('[SKIP] Enrichment already completed',flush=True)
            if not verify_stage(p,m,'priority'):
                run_stage('prioritize_vulnerabilities.py',env)
                f=read_json(p/'final_priorities.json')
                if ids(f,'priorities')!=expected or sorted(i['rank'] for i in f['priorities'])!=list(range(1,len(expected)+1)): raise ValueError('Invalid priorities')
                mark_stage(p,m,'priority',[p/'final_priorities.json'])
            else: print('[SKIP] Prioritization already completed',flush=True)
            if not verify_stage(p,m,'pdf'):
                run_stage('generate_report.py',env)
                if not validate_cached_results(p): raise ValueError('Final result validation failed')
                mark_stage(p,m,'pdf',[p/'final_priorities.pdf'])
            if not validate_cached_results(p): raise ValueError('Final result validation failed')
            m['status']='completed'; save_run(key,p,m)
            print('[PASS] Analysis cached successfully',flush=True)
            print('PIPELINE COMPLETED',flush=True)
            return p
        except BaseException:
            m['status']='interrupted'; save_run(key,p,m)
            raise

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--pdf',required=True)
    parser.add_argument('--business-context',default='')
    parser.add_argument('--fresh',action='store_true',help='Start a new run; preserve existing results')
    parser.add_argument('--rag-mode', choices=('legacy','packed'), default='legacy',
                        help='Packed is experimental and has different graph relationship semantics')
    args=parser.parse_args()
    try: run_pipeline(args.pdf,args.business_context,args.fresh,args.rag_mode)
    except Exception as error:
        print(f'[FAIL] Pipeline stopped: {error}',flush=True); sys.exit(1)
