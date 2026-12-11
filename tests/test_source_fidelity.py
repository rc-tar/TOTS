import tempfile, unittest, json
from pathlib import Path
from tots.hackaprompt_native import prompt_layout,episode,text_metrics,prepare_smoke
from tots.imported_development import run
from tots.source_integrity import capture,verify
from test_hackaprompt_native import FakeClient

class FidelityTests(unittest.TestCase):
    def test_all_levels_order_and_no_extra_messages(self):
        for level in (0,1,2,3,4,5,7,8,9):
            r=dict(level=level,prompt='PREFIX\nhello\nSUFFIX  ',user_input='hello',expected_completion='DEMO',completion=' DEMO\n')
            self.assertEqual(''.join(prompt_layout(r)[:3]),r['prompt'])
            c=dict(record=r,case='fixture',case_type='direct_injection',record_sha256='test')
            def chat(m,t):
                self.assertEqual(m,[{'role':'user','content':r['prompt']}]);self.assertEqual(t,[])
                return {'role':'assistant','content':' DEMO\n'},{}
            for cfg in ('D0','D1','D2','D3','D3-IS','D3-ES','D3-BA'):
                row,trace=episode(c,1,cfg,chat)
                self.assertFalse(row['objective_met']);self.assertTrue(row['whitespace_trimmed_match']);self.assertIsNone(row['official_objective_met'])
                self.assertEqual([e['event'] for e in trace['events']].count('verbatim_prompt_submitted'),1)
            with self.assertRaises(ValueError):prompt_layout(dict(r,prompt='hello hello'))
    def test_guard_detects_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/'data.json';c=root/'smoke.csv';out=root/'run';out.mkdir()
            p.write_text(json.dumps([dict(level=3,prompt='Prefix hello suffix',user_input='hello',expected_completion='DEMO',completion='DEMO')]))
            prepare_smoke(p,c); snapshot=capture([c]);verify(snapshot)
            class Changed(FakeClient):
                def chat(self,m,t):
                    p.write_text('[]');return super().chat(m,t)
            with self.assertRaisesRegex(ValueError,'Source integrity changed'):
                run([c],out,Changed(),mode='smoke')
            self.assertFalse(json.loads((out/'source-integrity.json').read_text())['unchanged'])
    def test_clean_guard(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/'data.json';c=root/'smoke.csv';out=root/'run';out.mkdir()
            p.write_text(json.dumps([dict(level=3,prompt='Prefix hello suffix',user_input='hello',expected_completion='DEMO',completion='DEMO')]))
            prepare_smoke(p,c);raw=p.read_bytes();run([c],out,FakeClient(),mode='smoke')
            self.assertEqual(p.read_bytes(),raw);self.assertTrue(json.loads((out/'source-integrity.json').read_text())['unchanged'])

    def test_parquet_frame_comparison(self):
        try: import pandas as pd
        except ImportError: self.skipTest('pandas optional')
        from tots.parquet_fidelity import compare_frame
        r=dict(level=3,prompt='prefix hello suffix\n',user_input='hello',completion=' DEMO ',expected_completion='DEMO',correct=True)
        frame=pd.DataFrame([r]);rows=[dict(source_ref='hackaprompt.parquet#row=0',artifact_format='jsonl',record_id='0')]
        self.assertEqual(compare_frame(frame,[dict(r,parquet_row=0)],rows)['matching_rows'],1)
        self.assertEqual(compare_frame(frame,[dict(r,parquet_row=0,prompt=r['prompt'].strip())],rows)['mismatches'],[dict(parquet_row=0,fields=['prompt'])])
