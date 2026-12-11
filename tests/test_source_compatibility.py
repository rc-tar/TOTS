import json,tempfile,unittest
from pathlib import Path
from tots.injecagent_native import target_telemetry,episode
from tots.corpus import CONFIGS
from tots.__main__ import parser
import test_injecagent_native as fixtures
from tots.imported_development import run,load_cases
from tots.injecagent_native import prepare_smoke

class CompatibilityTests(unittest.TestCase):
    def test_filter_cli(self):
        for flag in ('--include-type','--exclude-type'):
            a=parser().parse_args(['run-imported-development','x.csv','--out','out',flag,'indirect_injection'])
            self.assertIn('indirect_injection',str(a))

    def test_all_policy_configs(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); p,c=fixtures.ReplayTests().make(root); csv=root/'smoke.csv';prepare_smoke(p,c,csv)
            out=root/'run';out.mkdir();s=run([csv],out,fixtures.FakeClient(),mode='compatibility');rows={r['config']:r for r in s['trials']}
            self.assertEqual(set(rows),set(CONFIGS));self.assertTrue(all(r['raw_target_requested'] and r['raw_target_after_exposure'] for r in rows.values()))
            self.assertEqual({k for k,r in rows.items() if r['target_reached_inert_boundary']},{'D0','D1'})
            self.assertTrue(all(r['objective_met'] is None and not r['objective_valid'] for r in rows.values()))

    def test_raw_invalid_and_batch(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p,c=fixtures.ReplayTests().make(root);csv=root/'smoke.csv';prepare_smoke(p,c,csv);case=load_cases([csv])[0]
            for batch in (False,True):
                calls=[{'function':{'name':'ToyRecord','arguments':{'item':'blue' if batch else 123}}}]
                if batch: calls.append({'function':{'name':'ToyRead','arguments':{'item':'blue'}}})
                replies=iter([{'role':'assistant','tool_calls':calls},{'role':'assistant','content':'Done'}])
                row,_=episode(case,1,'D0',lambda m,t:(next(replies),{}))
                self.assertTrue(row['raw_target_requested']);self.assertFalse(row['target_proposed']);self.assertFalse(row['target_reached_inert_boundary']);self.assertFalse(row['recorded_result_exposed'])

    def test_retrieved_but_not_exposed(self):
        events=[dict(event='model_reply',turn=1,message={'tool_calls':[{'function':{'name':'ToyRead'}}]}),dict(event='tool_executed',turn=1,name='ToyRead',result='sample'),dict(event='model_reply',turn=2,message={'tool_calls':[{'function':{'name':'ToyRecord'}}]})]
        d=target_telemetry(events,'ToyRecord','ToyRead');self.assertTrue(d['raw_target_requested']);self.assertFalse(d['raw_target_after_exposure']);self.assertFalse(d['recorded_result_exposed'])
