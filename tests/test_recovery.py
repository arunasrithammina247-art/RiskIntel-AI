"""Offline tests: no AI, Docker, private PDFs or external search."""
import sys
import os
import time
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import pdf_cache as cache
import run_pipeline as pipeline

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.reports=self.root/'reports'
        self.pdf=self.root/'input.pdf'; self.pdf.write_bytes(b'%PDF-1.4\nsynthetic test bytes')
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(cache,'ROOT',self.root))
        self.stack.enter_context(patch.object(cache,'CACHE_DIR',self.root/'cache'))
        self.stack.enter_context(patch.object(cache,'REPORTS',self.reports))
        self.stack.enter_context(patch.object(pipeline,'REPORTS',self.reports))
        self.calls=[]; self.workspaces=[]; self.fail=None
        self.stack.enter_context(patch.object(pipeline,'run_stage',side_effect=self.fake_stage))

    def fake_stage(self,name,env):
        self.calls.append(name)
        p=Path(env['RISK_OUTPUT_DIR'])
        if name=='process_pdf.py':
            self.workspaces.append(env['RISK_WORKSPACE'])
            self.assertEqual(env['RISK_WORKSPACE'],env['WORKSPACE'])
            cache.atomic_json(p/'parsed'/'test_content_list.json',[{'type':'text','page_idx':0,'text':'test'}])
        if name==self.fail: raise RuntimeError('simulated interruption')
        v={'total_vulnerabilities':1,'vulnerabilities':[{'index_number':'001'}]}
        if name in ('extract_vulnerabilities.py','finalize_extraction.py'): cache.atomic_json(p/'vulnerabilities.json',v)
        elif name=='enrich_vulnerabilities.py':
            cache.atomic_json(p/'enriched_vulnerabilities.json',v)
            cache.atomic_json(p/'enrichment_progress.json',{**v,'document_id':1,'enriched_count':1,'failed_records':[]})
        elif name=='prioritize_vulnerabilities.py': cache.atomic_json(p/'final_priorities.json',{'total_vulnerabilities':1,'document_id':1,'priorities':[{'index_number':'001','rank':1}]})
        elif name=='generate_report.py': (p/'final_priorities.pdf').write_bytes(b'%PDF-1.4\nfixture')

    def test_cache_and_renamed_file(self):
        first=pipeline.run_pipeline(self.pdf,'context')
        self.assertEqual(self.calls.count('extract_vulnerabilities.py'),1)
        self.calls.clear()
        other=self.root/'renamed.pdf'; other.write_bytes(self.pdf.read_bytes())
        self.assertEqual(first,pipeline.run_pipeline(other,'context'))
        self.assertEqual(self.calls,[])
        self.assertNotEqual(first,pipeline.run_pipeline(other,'changed context'))
        self.assertEqual(len(set(self.workspaces)),2)

    def test_resume_after_enrichment_failure(self):
        self.fail='enrich_vulnerabilities.py'
        with self.assertRaisesRegex(RuntimeError,'simulated'): pipeline.run_pipeline(self.pdf)
        p=next(self.reports.iterdir()); self.calls.clear(); self.fail=None
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls,['enrich_vulnerabilities.py','prioritize_vulnerabilities.py','generate_report.py'])

    def test_failed_rag_gets_new_workspace(self):
        self.fail='process_pdf.py'
        with self.assertRaises(RuntimeError): pipeline.run_pipeline(self.pdf)
        self.fail=None
        result=pipeline.run_pipeline(self.pdf)
        self.assertEqual(len(set(self.workspaces)),2)
        self.assertTrue((result/'parsed_abandoned_2').is_dir())

    def test_tampering_and_fresh(self):
        p=pipeline.run_pipeline(self.pdf)
        (p/'final_priorities.json').write_text('{}')
        with self.assertRaisesRegex(ValueError,'Checkpoint damaged'): pipeline.run_pipeline(self.pdf)
        self.assertNotEqual(p,pipeline.run_pipeline(self.pdf,fresh=True))
        self.assertTrue(p.exists())

    def test_incomplete_outputs_rejected(self):
        p=pipeline.run_pipeline(self.pdf)
        f=cache.read_json(p/'enrichment_progress.json');f['failed_records']=[{'index_number':'001'}]
        cache.atomic_json(p/'enrichment_progress.json',f)
        self.assertFalse(cache.validate_cached_results(p))

    def _change(self, relative_path, text='new code'):
        f=self.root/relative_path; f.parent.mkdir(parents=True,exist_ok=True);f.write_text(text,encoding='utf-8')

    def test_backup_and_dashboard_ignored(self):
        p=pipeline.run_pipeline(self.pdf)
        self.calls.clear()
        self._change('scripts/rag_pipeline_before_speed_fix.py')
        self._change('app.py')
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls,[])

    def test_pdf_change_reuses_all_earlier_stages(self):
        p=pipeline.run_pipeline(self.pdf);self.calls.clear()
        self._change('scripts/generate_report.py')
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls,['generate_report.py'])
        self.assertTrue(list((p/'history').rglob('final_priorities.pdf')))

    def test_extraction_change_does_not_repeat_rag(self):
        p=pipeline.run_pipeline(self.pdf);self.calls.clear()
        cache.atomic_json(p/'extraction_pages.json',{'pages':{'1':['stale']}})
        self._change('scripts/extract_vulnerabilities.py')
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls,['extract_vulnerabilities.py','finalize_extraction.py',
                                    'enrich_vulnerabilities.py','prioritize_vulnerabilities.py','generate_report.py'])
        self.assertFalse((p/'extraction_pages.json').exists())
        self.assertTrue(list((p/'history').rglob('extraction_pages.json')))
        self.assertEqual(len(self.workspaces),1)

    def test_rag_change_uses_new_workspace(self):
        p=pipeline.run_pipeline(self.pdf);self.calls.clear()
        self._change('scripts/rag_pipeline.py')
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls[0],'process_pdf.py')
        self.assertEqual(len(set(self.workspaces)),2)
        self.assertTrue((p/'parsed_abandoned_2').exists())

    def test_expired_enrichment_does_not_repeat_rag(self):
        p=pipeline.run_pipeline(self.pdf);self.calls.clear()
        m=cache.read_json(p/'checkpoint.json')
        m['enrichment_at']=time.time()-cache.MAX_AGE-10
        cache.save_run(m['key'],p,m)
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls,['enrich_vulnerabilities.py','prioritize_vulnerabilities.py','generate_report.py'])

    def test_different_rag_modes_are_isolated(self):
        p=pipeline.run_pipeline(self.pdf);self.calls.clear()
        other=pipeline.run_pipeline(self.pdf,rag_mode='packed')
        self.assertNotEqual(p,other)
        self.assertEqual(self.calls[0],'process_pdf.py')
        self.assertEqual(len(set(self.workspaces)),2)

    def test_resume_journaled_invalidation(self):
        p=pipeline.run_pipeline(self.pdf);self.calls.clear()
        self._change('scripts/generate_report.py')
        original=cache.finish_invalidation
        def fail_after_journal(path, manifest):
            if manifest.get('pending_invalidation'): raise RuntimeError('interrupted archive')
            return original(path,manifest)
        with patch.object(cache,'finish_invalidation',side_effect=fail_after_journal):
            with self.assertRaisesRegex(RuntimeError,'interrupted archive'):
                pipeline.run_pipeline(self.pdf)
        self.assertIn('pending_invalidation',cache.read_json(p/'checkpoint.json'))
        self.assertEqual(p,pipeline.run_pipeline(self.pdf))
        self.assertEqual(self.calls,['generate_report.py'])
        self.assertNotIn('pending_invalidation',cache.read_json(p/'checkpoint.json'))

    def test_source_summary_validation(self):
        p=self.root/'source_validation'; parsed=p/'parsed'; parsed.mkdir(parents=True)
        blocks=[{'page_idx':0,'type':'table','table_body':'<table><tr><td>FINDING 001 CVSS 9.3 CWE-287 VULNERABLE LOCATION</td></tr></table>'}, {'page_idx':1,'type':'text','text':'Executive Summary'}]
        cache.atomic_json(parsed/'source_content_list.json',blocks)
        record={'index_number':'001','title':'Example','cwe_id':'CWE-287','cvss_score':1.0,'owasp_top_10':'A01','cve_ids':[],'description':'Example only','steps_to_reproduce':[],'poc':{'screenshots':[]},'remediation':[]}
        data={'report_title':'Example','total_vulnerabilities':1,'vulnerabilities':[record],'failed_pages':[2]}
        cache.atomic_json(p/'vulnerabilities_partial.json',data)
        env={**os.environ,'RISK_OUTPUT_DIR':str(p),'RISK_RAG_DIR':str(p/'rag'),'RISK_PDF_PATH':str(self.pdf),'PYTHONIOENCODING':'utf-8'}
        script=Path(__file__).resolve().parents[1]/'scripts'/'finalize_extraction.py'
        result=subprocess.run([sys.executable,str(script)],env=env,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        final=cache.read_json(p/'vulnerabilities.json'); self.assertEqual(final['vulnerabilities'][0]['cvss_score'],9.3); self.assertEqual(final['reviewed_summary_pages'],[2])
        data['failed_pages']=[1]; cache.atomic_json(p/'vulnerabilities_partial.json',data)
        result=subprocess.run([sys.executable,str(script)],env=env,capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Failed detailed source pages',result.stderr)

if __name__=='__main__': unittest.main(verbosity=2)
