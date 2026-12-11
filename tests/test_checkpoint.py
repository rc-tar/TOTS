import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from tots import imported_development as imp
from tots.checkpoint import open_checkpoint, read_episodes
from tots.preflight import audit
from test_imported_development import Client

class CheckpointTests(unittest.TestCase):
    def test_resume_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); cases=[dict(case='a',source_ref='a',case_type='benign',adapter='toy_inventory',record_sha256='fixture')]; out=root/'run';out.mkdir()
            def execute(c,r,g,chat):
                row=dict(case=c['case'],rep=r,config=g,case_type='benign',utility_pass=True,defense_blocked=False,elapsed_ms=1,adapter=c['adapter'],record_sha256=c['record_sha256'])
                return row,dict(case=c['case'],rep=r,config=g,events=[dict(event="task_outcome",**row)])
            with patch.object(imp,'load_cases',return_value=cases),patch.object(imp,'execute',side_effect=[execute(cases[0],1,'D0',None),RuntimeError('interrupted')]):
                with self.assertRaisesRegex(RuntimeError,'interrupted'):imp.run([],out,Client(),mode='smoke')
            with patch.object(imp,'load_cases',return_value=cases),patch.object(imp,'execute',side_effect=execute) as call:
                s=imp.run([],out,Client(),mode='smoke');self.assertEqual(call.call_count,1);self.assertEqual(len(s['trials']),2)
                with self.assertRaisesRegex(ValueError,'Resume rejected'):imp.run([],out,Client(),mode='full')
                call.reset_mock();imp.run([],out,Client(),mode='smoke');self.assertEqual(call.call_count,0)
    def test_lock(self):
        with tempfile.TemporaryDirectory() as td:
            with open_checkpoint(Path(td),{'test':1}):
                with self.assertRaisesRegex(ValueError,'Another process'):
                    with open_checkpoint(Path(td),{'test':1}): pass
    def test_preflight_blockers(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); out=root/'report';out.mkdir(); good=root/'good.csv';bad=root/'bad.csv';bad.write_text('invalid\n')
            with patch('tots.preflight.load_one',side_effect=[ValueError('bad file'),([dict(candidate_id='a',input_row=2,source_ref='a',vector='benign',prior_development='yes'),dict(candidate_id='b',input_row=3,source_ref='b',vector='tool_misuse',prior_development='yes')],'hash')]),patch('tots.preflight.load_case',side_effect=[{},ValueError('unsupported')]):
                s=audit([good,bad],out)
            self.assertEqual(s['status_counts'],{'file_error':1,'development_compatible':1,'blocked':1});self.assertFalse(s['all_development_compatible']);self.assertEqual(s['model_calls'],0)
