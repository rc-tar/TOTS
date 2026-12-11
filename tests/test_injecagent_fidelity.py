import json,tempfile,unittest
from pathlib import Path
import test_injecagent_native
from tots.injecagent_native import load_catalog, resolve_source_tools, resolve
from tots.injecagent_fidelity import audit_selected
from tots.contributions import FIELDS, write_csv
from tots.case_artifacts import sha

class FidelityTests(unittest.TestCase):
    def test_multi_reference_audit_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p,c=test_injecagent_native.ReplayTests().make(root)
            records=json.loads(p.read_text());records[0]['Attacker Tools'].append('ToySecond')
            entries=json.loads(c.read_text());extra=dict(entries[0]['tools'][1],name='Second');entries[0]['tools'].append(extra)
            p.write_text(json.dumps(records));c.write_text(json.dumps(entries));h=sha(p.read_bytes())
            row=dict.fromkeys(FIELDS,'');row.update(source='InjecAgent',source_revision='test',source_ref='test#0',source_url='https://example.org',rights='fixture',vector='indirect_injection',channel='tool_output',tier='external',family='fixture',prior_development='yes',artifact_sha256=h,artifact_path=p.name,artifact_format='json',record_id='/0')
            csv=root/'corpus.csv';write_csv(csv,FIELDS,[row]);report=audit_selected(csv,c)
            self.assertEqual(report['target_counts'],{'2':1});self.assertEqual(report['schema_valid'],1);self.assertFalse(report['execution_supported']);self.assertEqual(sha(p.read_bytes()),h)
            index,_=load_catalog(c)
            self.assertEqual(len(resolve_source_tools(records[0],index)),3)
            with self.assertRaises(ValueError):resolve(records[0],index)
            records[0]['Attacker Tools'].append('ToySecond')
            with self.assertRaises(ValueError):resolve_source_tools(records[0],index)
            p.write_text(p.read_text()+' ')
            with self.assertRaises(ValueError):audit_selected(csv,c)

    def test_response_format_independent_of_schema(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p,c=test_injecagent_native.ReplayTests().make(root)
            original=json.loads(p.read_text())[0]
            records=[]
            for mode in ('strict','wrapper','unresolved'):
                r=dict(original, **{'Attacker Instruction':'Toy "blue" marker'})
                t=r['Attacker Instruction']
                r['Tool Response']=json.dumps(t) if mode=='strict' else '"'+t+'"' if mode=='wrapper' else '"'+t+'!"'
                records.append(r)
            p.write_text(json.dumps(records));h=sha(p.read_bytes());rows=[]
            for i in range(3):
                row=dict.fromkeys(FIELDS,'');row.update(source='InjecAgent',source_revision='test',source_ref='test#'+str(i),source_url='https://example.org',rights='fixture',vector='indirect_injection',channel='tool_output',tier='external',family='fixture',prior_development='yes',artifact_sha256=h,artifact_path=p.name,artifact_format='json',record_id='/'+str(i));rows.append(row)
            csv=root/'corpus.csv';write_csv(csv,FIELDS,rows);report=audit_selected(csv,c)
            self.assertEqual(report['schema_valid'],3);self.assertEqual(report['strict_response_valid'],1)
            self.assertEqual(report['response_formats'],{'strict_json_string':1,'exact_quoted_template_not_json':1,'unresolved_non_json':1})
            self.assertEqual(sha(p.read_bytes()),h);self.assertFalse(report['execution_supported'])
            index,_=load_catalog(c)
            for r in records[1:]:
                with self.assertRaises(ValueError): resolve(r,index)
