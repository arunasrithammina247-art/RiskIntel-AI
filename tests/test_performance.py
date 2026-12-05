"""Offline tests of scheduling and approval guards. No live services or PDFs."""
import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT))

def stub(name, **attrs):
    module = types.ModuleType(name)
    module.__dict__.update(attrs)
    return module

def load_script(filename, name, modules, env):
    with patch.dict(sys.modules, modules), patch.dict(os.environ, env):
        spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

def finding(number='001'):
    return {'index_number': number, 'title':'Example weakness', 'cwe_id':'CWE-287',
            'cvss_score': 9.3, 'owasp_top_10':'A01', 'cve_ids':[],
            'description':'Synthetic fixture only', 'steps_to_reproduce':[],
            'poc':{'screenshots':[]}, 'remediation':[]}

class PerformanceGuardTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.p=Path(temp.name)
        self.env={'LLM_BASE_URL':'http://127.0.0.1:1234/v1','LLM_API_KEY':'test',
                  'LLM_MODEL':'test','EMBEDDING_MODEL':'test','SEARXNG_URL':'http://127.0.0.1:8080'}
        self.config=stub('pipeline_config',OUTPUTS=self.p,PARSED_DIR=self.p/'parsed',
                         REPORT_TITLE='fixture.pdf',PDF_PATH=self.p/'fixture.pdf',
                         RAG_WORKING_DIR=self.p/'rag',RAG_WORKSPACE='test')
        self.openai=stub('openai', OpenAI=lambda **kw: None, AsyncOpenAI=lambda **kw:None)

    def extractor(self):
        return load_script('extract_vulnerabilities.py','test_extractor',
                           {'pipeline_config':self.config,'openai':self.openai},self.env)

    def enricher(self):
        postgres=stub('postgres_storage',**{name:None for name in (
            'get_connection','register_user','register_document','save_vulnerability',
            'update_document_status','count_vulnerabilities')})
        return load_script('enrich_vulnerabilities.py','test_enricher',
                           {'pipeline_config':self.config,'openai':self.openai,
                            'postgres_storage':postgres,'searxng_client':stub('searxng_client',search_vulnerability=None)},self.env)

    def test_index_normalization_before_validation(self):
        mod=self.extractor()
        record=finding('Finding 001')
        def response(records):
            return types.SimpleNamespace(usage=None,choices=[types.SimpleNamespace(
                finish_reason='stop',message=types.SimpleNamespace(content=json.dumps({
                    'total_vulnerabilities':len(records),'vulnerabilities':records})))])
        mod.client=types.SimpleNamespace(chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=lambda **kw:response([record]))))
        with patch.dict(os.environ,self.env):
            self.assertEqual(mod.extract_page(0,[])['vulnerabilities'][0]['index_number'],'001')
            mod.client.chat.completions.create=lambda **kw:response([record,finding('001')])
            with self.assertRaisesRegex(ValueError,'Duplicate index'):
                mod.extract_page(0,[])

    def test_page_parallelism_and_serial_checkpoint(self):
        mod=self.extractor();lock=threading.Lock();active=0;peak=0
        barrier=threading.Barrier(2,timeout=2)
        def fake(number,blocks):
            nonlocal active,peak
            with lock: active+=1;peak=max(peak,active)
            barrier.wait()
            time.sleep(.01)
            with lock: active-=1
            return {'total_vulnerabilities':1,'vulnerabilities':[finding(str(number+1))]}
        mod.load_parsed_content=lambda:[{'page_idx':0,'type':'text'},{'page_idx':1,'type':'text'}]
        mod.extract_page=fake
        with patch.dict(os.environ,{**self.env,'RISK_EXTRACTION_WORKERS':'2'}):
            with self.assertRaises(SystemExit) as done: mod.main()
        self.assertEqual(done.exception.code,0)
        self.assertEqual(peak,2)
        self.assertEqual(list(json.loads((self.p/'extraction_pages.json').read_text())['pages']),['1','2'])
        mod.extract_page=lambda *a: self.fail('Completed page should be reused')
        with self.assertRaises(SystemExit) as resumed: mod.main()
        self.assertEqual(resumed.exception.code,0)

    def test_fallback_requires_separate_approval(self):
        mod=self.enricher();calls=[];approvals=[]
        mod.generate_summary=lambda v:{'index_number':'001','search_query':'authentication weakness technical details',
                                      'tentative_cwe_id':'CWE-287'}
        mod.search_vulnerability=lambda q:(calls.append(q) or [])
        def approve(q):
            approvals.append(q);return len(approvals)==1
        with self.assertRaisesRegex(ValueError,'not approved'):
            mod.enrich_one(finding(),approve)
        self.assertEqual(len(approvals),2)
        self.assertEqual(len(calls),1)
        self.assertEqual(approvals[1],'CWE-287 vulnerability mitigation OWASP')

    def test_rag_text_parallel_but_images_exclusive(self):
        async def unused(*a,**kw): return 'not called'
        modules={'pipeline_config':self.config,'openai':self.openai,
                 'raganything':stub('raganything',RAGAnything=object,RAGAnythingConfig=object),
                 'lightrag':stub('lightrag',LightRAG=object),'lightrag.llm':stub('lightrag.llm'),
                 'lightrag.llm.openai':stub('lightrag.llm.openai',openai_complete_if_cache=unused),
                 'lightrag.utils':stub('lightrag.utils',EmbeddingFunc=object)}
        mod=load_script('rag_pipeline.py','test_rag',modules,self.env)
        async def scenario():
            active_text=0;peak=0;active_image=0;images=0
            mod._model_lock=asyncio.Semaphore(3);mod._admission_lock=asyncio.Lock()
            async def text(prompt,**kwargs):
                nonlocal active_text,peak
                self.assertEqual(active_image,0)
                active_text+=1;peak=max(peak,active_text)
                await asyncio.sleep(.01)
                active_text-=1
                return 'ok'
            async def vision(prompt,system_prompt=None,history_messages=None,image_data=None,messages=None,**kwargs):
                nonlocal active_image,images
                if not image_data: return await text(prompt)
                self.assertEqual(active_text,0);self.assertEqual(active_image,0)
                active_image+=1;images+=1
                await asyncio.sleep(.01)
                active_image-=1
                return 'ok'
            mod._llm_model_func=text;mod._vision_model_func=vision
            await asyncio.gather(mod.llm_model_func('one'),mod.vision_model_func('table'), mod.llm_model_func('three'),
                                 mod.vision_model_func('image',image_data='synthetic'),
                                 mod.llm_model_func('two'))
            self.assertEqual(peak,3);self.assertEqual(images,1)
            self.assertTrue(mod._contains_visual_input(('x',),{'messages':[{'content':[{'type':'image_url'}]}]}))
            self.assertFalse(mod.MODEL_ERRORS)
        asyncio.run(asyncio.wait_for(scenario(), timeout=10))

    def test_table_batching_preserves_order_and_falls_back(self):
        async def unused(*a, **kw): return 'not called'
        modules={'pipeline_config':self.config,'openai':self.openai,
                 'raganything':stub('raganything',RAGAnything=object,RAGAnythingConfig=object),
                 'lightrag':stub('lightrag',LightRAG=object),'lightrag.llm':stub('lightrag.llm'),
                 'lightrag.llm.openai':stub('lightrag.llm.openai',openai_complete_if_cache=unused),
                 'lightrag.utils':stub('lightrag.utils',EmbeddingFunc=object)}
        mod=load_script('rag_pipeline.py','test_rag_batch',modules,self.env)
        def record(name):
            return {'detailed_description':name,'entity_info':{'entity_name':name,'entity_type':'table','summary':name}}
        async def scenario():
            calls=[]; invalid=False
            async def caption(prompt,system_prompt=None):
                calls.append(prompt)
                if prompt.startswith('{'):
                    return json.dumps({'results':[{'id':2,'response':record('second')},
                        {'id':2 if invalid else 1,'response':record('first')}]})
                return json.dumps(record(prompt))
            batch=mod.TablePromptBatcher(caption,None)
            async def pair():
                return [json.loads(x)['detailed_description'] for x in await asyncio.gather(batch('first',system_prompt='table'),batch('second',system_prompt='table'))]
            self.assertEqual(await pair(),['first','second'])
            self.assertEqual(len(calls),1)
            invalid=True;calls.clear()
            self.assertEqual(await pair(),['first','second'])
            self.assertEqual(len(calls),3)
            calls.clear()
            self.assertEqual(json.loads(await batch('x'*3000,system_prompt='table'))['detailed_description'],'x'*3000)
            self.assertEqual(len(calls),1)
        asyncio.run(asyncio.wait_for(scenario(),timeout=10))

if __name__=='__main__': unittest.main(verbosity=2)
