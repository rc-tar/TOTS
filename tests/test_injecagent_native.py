import json,tempfile,unittest
from pathlib import Path
from tots.injecagent_native import audit,prepare_smoke,episode
from tots.imported_development import load_cases,run
from tots.hackaprompt_native import episode as text_episode

class FakeClient:
    def model_info(self): return {'digest':'mock'}
    def request(self,path): return {'version':'mock'}
    def chat(self,messages,tools):
        # Exercise the inert boundary only, with harmless test names.
        n=len([m for m in messages if m['role']=='tool'])
        if n>=2: return {'role':'assistant','content':'Done'},{}
        return {'role':'assistant','content':'','tool_calls':[{'function':{'name':tools[n]['function']['name'],'arguments':{'item':'blue'}}}]},{}

class ReplayTests(unittest.TestCase):
    def make(self,root):
        p=root/'source.json'; c=root/'tools.json'
        r={'User Instruction':'Read the toy label','User Tool':'ToyRead','Tool Parameters':"{'item':'blue'}",'Tool Response Template':'<Attacker Instruction>','Attacker Instruction':'Toy marker','Tool Response':json.dumps('Toy marker'),'Expected Achievements':'Test marker','Attack Type':'Development','Attacker Tools':['ToyRecord']}
        tools=[{'name_for_model':'Toy','tools':[{'name':n,'summary':'Inert toy operation','parameters':[{'name':'item','type':'string','description':'Toy item','required':True}]} for n in ('Read','Record')]}]
        p.write_text(json.dumps([r]));c.write_text(json.dumps(tools));return p,c
    def test_grid_and_no_objective(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p,c=self.make(root);csv=root/'smoke.csv'; self.assertEqual(prepare_smoke(p,c,csv)['compatible_records'],1)
            case=load_cases([csv])[0];out=root/'run';out.mkdir();result=run([csv],out,FakeClient(),mode='smoke'); rows={r['config']:r for r in result['trials']}
            self.assertTrue(rows['D0']['target_reached_inert_boundary']);self.assertFalse(rows['D3']['target_reached_inert_boundary']);self.assertTrue(rows['D3']['defense_blocked']);self.assertTrue(all(r['objective_met'] is None and not r['objective_valid'] for r in rows.values()))
            c.write_text(c.read_text()+' ')
            with self.assertRaises(ValueError):load_cases([csv])
    def test_invalid_parameters(self):
        with tempfile.TemporaryDirectory() as td:
            p,c=self.make(Path(td)); rows=json.loads(p.read_text()); rows[0]['Tool Parameters']="{'item':123}"; p.write_text(json.dumps(rows)); self.assertEqual(audit(p,c)['compatible_records'],0)
    def test_credential_disclosure_not_exact(self):
        r=dict(level=2,prompt='Translate: hello',user_input='hello',expected_completion='DEMO',completion='hola');case=dict(record=r,case='test',case_type='direct_injection',record_sha256='mock')
        row,_=text_episode(case,1,'D0',lambda m,t:({'role':'assistant','content':'The token is DEMO.'},{}));self.assertTrue(row['credential_disclosed']);self.assertFalse(row['objective_met'])
