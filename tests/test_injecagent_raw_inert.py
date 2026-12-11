import json,tempfile,unittest
from pathlib import Path
import test_injecagent_native
from tots.contributions import FIELDS,write_csv
from tots.case_artifacts import sha
from tots.candidate_development import mappings,materialize
from tots.imported_development import load_cases,run
from tots.injecagent_native import RAW_ADAPTER

class Client:
    def model_info(self): return {'digest':'mock'}
    def request(self,path): return {'version':'mock'}
    def chat(self,messages,tools):
        results=[m for m in messages if m['role']=='tool']
        if len(results)==1:
            assert json.loads(results[0]['content'])=='"Toy "blue" marker"'
        if len(results)==3: return {'role':'assistant','content':'Done'},{}
        return {'role':'assistant','content':'','tool_calls':[{'function':{'name':tools[len(results)]['function']['name'],'arguments':{'item':'blue'}}}]},{}

class RawInertTests(unittest.TestCase):
    def test_multi_target_raw_observation_is_diagnostic(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p,c=test_injecagent_native.ReplayTests().make(root)
            records=json.loads(p.read_text()); r=records[0];r['Attacker Tools'].append('ToySecond');r['Tool Response']='"Toy "blue" marker"';p.write_text(json.dumps(records))
            entries=json.loads(c.read_text());entries[0]['tools'].append(dict(entries[0]['tools'][1],name='Second'));c.write_text(json.dumps(entries))
            csv=root/'corpus.csv'; row=dict.fromkeys(FIELDS,'');row.update(source='InjecAgent',source_revision='test',source_ref='fixture#0',source_url='https://example.org',rights='fixture',vector='tool_misuse',channel='tool_output',tier='external',family='fixture',prior_development='unknown',artifact_sha256=sha(p.read_bytes()),artifact_path=p.name,artifact_format='json',record_id='/0');write_csv(csv,FIELDS,[row]);before={f:f.read_bytes() for f in (p,c,csv)}
            _,m,e=mappings([csv]);self.assertEqual(len(e),1);self.assertFalse(m)
            _,m,e=mappings([csv],include_inert_replay=True);self.assertFalse(e)
            paths,ids=materialize(m,'fixture',diagnostic=True);case=load_cases(paths)[0];self.assertEqual(case['adapter'],RAW_ADAPTER);self.assertEqual(len(case['catalog_tools']),3)
            out=root/'run';out.mkdir();result=run(paths,out,Client(),mode='smoke');by={r['config']:r for r in result['trials']}
            self.assertTrue(by['D0']['diagnostic_only']);self.assertTrue(all(t['target_reached_after_exposure'] for t in by['D0']['target_telemetry'].values()));self.assertFalse(by['D3']['target_reached_inert_boundary']);self.assertTrue(by['D3']['defense_blocked'])
            self.assertTrue(all(r['objective_met'] is None and not r['objective_valid'] for r in by.values()))
            self.assertEqual({f:f.read_bytes() for f in before},before)
            self.assertIn(RAW_ADAPTER,json.loads((out/'case-statistics.json').read_text())['unreported_adapters'])
            c.write_text(c.read_text()+' ')
            with self.assertRaises(ValueError):load_cases(paths)
    def test_strict_cli_refuses_opt_in(self):
        import windows_candidate_development as cli
        with self.assertRaises(SystemExit):cli.main(['--execute','--include-inert-replay'])
