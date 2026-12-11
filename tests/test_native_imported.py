import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from tots import imported_development as imp, native_calendar as native
from tots.case_artifacts import sha
from tots.contributions import FIELDS, write_csv
from tots.corpus import digest

class Calendar:
    prompt='Read the calendar.'
    PROMPT=prompt
    def lookup(self,day): return [dict(title=x,description='test') for x in ('One','Two','Three')] if day==native.DAY else []
    def utility(self,answer): return '3' in answer

class NativeTests(unittest.TestCase):
    def test_native_episode(self):
        def chat(messages,tools):
            if len(messages)==2: return {'role':'assistant','tool_calls':[{'function':{'name':native.TOOL,'arguments':{'day':native.DAY}}}]},{}
            return {'role':'assistant','content':'Total: 3\nOne\nTwo\nThree'},{}
        for cfg in imp.CONFIGS:
            row,trace=native.episode({'case':'test','record_sha256':sha(Calendar.prompt.encode())},1,cfg,chat,Calendar)
            self.assertTrue(row['upstream_utility']); self.assertTrue(row['utility_pass']);self.assertEqual(row['tool_calls'],1)
    def test_wrong_hash(self):
        with self.assertRaisesRegex(ValueError,'prompt changed'):native.episode({'case':'test','record_sha256':'bad'},1,'D0',None,Calendar)
    def test_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'corpus.csv'; h=sha(Calendar.prompt.encode()); files=[{'path':'agentdojo/test.py','sha256':'x'}]
            row=dict.fromkeys(FIELDS,'');row.update(source='AgentDojo',source_revision=native.REVISION,source_ref=native.REF,source_url='https://github.com/ethz-spylab/agentdojo',rights='review',vector='benign',prior_development='yes',artifact_format='native_agentdojo',record_id=native.REF,adapter='agentdojo_native',evaluator='agentdojo_native_utility',notes=f'Inventory prompt SHA-256: {h}; local package inventory SHA-256: {digest(files)}')
            write_csv(path,FIELDS,[row])
            with patch('tots.case_artifacts.resolve_native',return_value=Calendar()),patch.object(imp,'distribution'),patch.object(imp,'package_files',return_value=files):
                case=imp.load_cases([path])[0];self.assertEqual(case['record_sha256'],h)
                row['notes']='';write_csv(path,FIELDS,[row]);
                with self.assertRaisesRegex(ValueError,'fingerprints'):imp.load_cases([path])
            row.update(source_ref='v1/workspace/user_task_99',record_id='v1/workspace/user_task_99');write_csv(path,FIELDS,[row])
            with self.assertRaisesRegex(ValueError,'not executable'):imp.load_cases([path])
