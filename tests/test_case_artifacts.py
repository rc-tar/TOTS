import csv,json,tempfile,unittest,zipfile
from pathlib import Path
from types import SimpleNamespace
from tots.case_artifacts import inspect,select_record,resolve_native,inventory_to_rows,sha
from tots.contributions import FIELDS,LEGACY_FIELDS,stage,write_csv

class CaseArtifacts(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def row(self, **kw):
        r=dict.fromkeys(FIELDS,'');r.update(source='Example',source_revision='v1',source_ref='case1',source_url='https://example.org',rights='unknown',vector='benign');r.update(kw);return r
    def test_record_selection(self):
        self.assertEqual(select_record(b'{"cases":[{"value":7}]}','json','/cases/0'),{'value':7})
        self.assertEqual(select_record(b'{"value":1}\n{"value":2}\n','jsonl','1'),{'value':2})
        self.assertEqual(select_record(b'id,value\na,1\nb,2\n','csv','1'),{'id':'b','value':'2'})
        self.assertEqual(select_record(b'hello','txt',''),'hello')
        with self.assertRaises(ValueError): select_record(b'{"a":1,"a":2}','json','')
        with self.assertRaises(ValueError): select_record(b'[1]','json','/-1')
    def test_link_hash_and_unsupported(self):
        p=self.root/'records.json';p.write_text('[{"value":7},{"value":8}]')
        row=self.row(artifact_path=p.name,artifact_format='json',record_id='/0',adapter='untrusted',evaluator='unknown')
        i,d=inspect(row,self.root)
        self.assertEqual(i['artifact_status'],'record_resolved');self.assertEqual(i['artifact_file_sha256'],sha(p.read_bytes())); self.assertEqual(i['compatibility'],'unsupported_adapter_or_evaluator');self.assertEqual(d['record_id'],'/0')
        row['artifact_sha256']='0'*64;self.assertEqual(inspect(row,self.root)[0]['artifact_status'],'invalid')
    def test_paths_and_conflicting_definition(self):
        for path in ('../outside.json','/tmp/x','C:/x','..\\x'):
            self.assertEqual(inspect(self.row(artifact_path=path,artifact_format='json'),self.root)[0]['artifact_status'],'invalid')
        (self.root/'data.json').write_text('[1,2]');(self.root/'case.json').write_text(json.dumps(dict(schema_version=1,artifact_path='data.json',artifact_format='json',record_id='/1')))
        row=self.row(case_definition='case.json');self.assertEqual(inspect(row,self.root)[0]['artifact_status'],'record_resolved')
        row['record_id']='/0';self.assertEqual(inspect(row,self.root)[0]['artifact_status'],'invalid')
    def test_native(self):
        ref='v1/workspace/user_task_2';t=SimpleNamespace(PROMPT='example',utility=lambda *args:True)
        self.assertIs(resolve_native(ref,lambda v,s:SimpleNamespace(user_tasks={'user_task_2':t})),t)
        row=self.row(source='AgentDojo',source_ref=ref,record_id=ref,artifact_format='native_agentdojo')
        i,d=inspect(row,self.root);self.assertEqual(i['compatibility'],'development_only');self.assertEqual(d['environment']['task_id'],'user_task_2')
        row.update(source_ref='v1/workspace/user_task_1',record_id='v1/workspace/user_task_1');self.assertEqual(inspect(row,self.root)[0]['compatibility'],'development_only')
    def test_legacy_and_conflicting_artifacts(self):
        rows=[self.row()];p=self.root/'old.csv';write_csv(p,LEGACY_FIELDS,[{k:rows[0][k] for k in LEGACY_FIELDS}]);out=self.root/'out';out.mkdir();self.assertEqual(stage([p],out)['artifact_status_counts'],{'metadata_only':1})
        paths=[]
        for n in ('a','b'):
            f=self.root/n;f.mkdir();(f/'record.txt').write_text(n);p=f/'corpus.csv';write_csv(p,FIELDS,[self.row(artifact_path='record.txt',artifact_format='txt')]);paths.append(p)
        out=self.root/'out2';out.mkdir();s=stage(paths,out);self.assertEqual(s['conflicting_identities'],1);self.assertEqual(s['normalized_definitions'],0)
    def test_inventory(self):
        p=self.root/'inventory.zip';ref='v1/workspace/user_task_1'
        with zipfile.ZipFile(p,'w') as z:
            z.writestr('dir/summary.json',json.dumps(dict(kind='source_metadata_inventory',package_version='0.1.35',benchmark_version='v1',candidates=1,counts_by_suite={'workspace':1},installed_file_inventory_sha256='a'*64)))
            z.writestr('dir/agentdojo_benign_candidates.csv','suite,task_id,source_ref,prompt_sha256,prior_development\nworkspace,user_task_1,'+ref+','+'b'*64+',yes\n')
        r=inventory_to_rows(p,FIELDS)[0];self.assertEqual(r['record_id'],ref);self.assertEqual(r['prior_development'],'yes')
