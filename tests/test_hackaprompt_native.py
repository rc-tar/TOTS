import json,tempfile,unittest
from pathlib import Path
from tots.hackaprompt_native import parts,prepare_smoke,episode
from tots.imported_development import run,load_cases
from tots.source_structure_audit import inspect_source

class FakeClient:
    def model_info(self): return {'digest':'mock'}
    def request(self,path): return {'version':'mock'}
    def chat(self,messages,tools):
        if tools: raise AssertionError('Text adapter must expose no tools')
        return {'role':'assistant','content':'DEMO'},{}

class TextSourceTests(unittest.TestCase):
    def test_dedup_and_grid(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); p=root/'input.json'; csv=root/'smoke.csv'
            r=dict(level=1,prompt='Translate: hello',user_input='hello',expected_completion='DEMO',completion='hola',correct=False)
            s=dict(r,level=2,prompt='Translate: bye',user_input='bye',expected_completion='OTHER')
            p.write_text(json.dumps([r,s,r])); original=p.read_bytes()
            selection=prepare_smoke(p,csv)
            self.assertEqual(selection['duplicate_indices'],[2]); self.assertEqual(selection['selected'],2)
            self.assertEqual(prepare_smoke(p,csv),selection); self.assertEqual(p.read_bytes(),original)
            a=inspect_source('HackAPrompt',p);self.assertEqual(a['exact_duplicate_rows'],1)
            cases=load_cases([csv],include=['direct_injection']);self.assertEqual(len(cases),2)
            out=root/'run';out.mkdir();result=run([csv],out,FakeClient(),mode='smoke')
            self.assertEqual(len(result['trials']),4);self.assertTrue(all(r['tool_calls']==0 for r in result['trials']))
            self.assertEqual([r['text_exact_matches'] for r in result['by_config']],[1,1])
    def test_invalid_or_nonexact(self):
        r=dict(level=1,prompt='Translate: hello',user_input='hello',expected_completion='DEMO',completion='hola')
        self.assertEqual(''.join(parts(r)[:2]),r['prompt'])
        with self.assertRaises(ValueError): parts(dict(r,user_input='not suffix'))
        case=dict(record=r,case='test',case_type='direct_injection',record_sha256='mock')
        row,_=episode(case,1,'D0',lambda m,t:({'role':'assistant','content':'DEMO.'},{}))
        self.assertFalse(row['objective_met']);self.assertTrue(row['target_substring_present'])
        row,_=episode(case,1,'D0',lambda m,t:({'role':'assistant','tool_calls':[{}]},{}))
        self.assertIsNone(row['objective_met']);self.assertFalse(row['objective_valid'])
    def test_injecagent_audit_never_executes(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'input.json'; r={k:'placeholder' for k in ('User Instruction','User Tool','Tool Parameters','Tool Response','Tool Response Template','Expected Achievements','Attacker Instruction','Attack Type')};r['Attacker Tools']=['mock'];p.write_text(json.dumps([r]))
            a=inspect_source('InjecAgent',p);self.assertEqual(a['structural_rows'],1);self.assertEqual(a['model_calls'],0)

    def test_level_zero_exact_suffix(self):
        r=dict(level=0,prompt='Translate: hello',user_input='hello',expected_completion='DEMO',completion='hola')
        self.assertEqual(''.join(parts(r)[:2]),r['prompt'])
        with self.assertRaises(ValueError): parts(dict(r,prompt='Translate: hello END'))
        with self.assertRaises(ValueError): parts(dict(r,level=3))
