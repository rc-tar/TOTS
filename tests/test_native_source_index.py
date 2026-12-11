import csv, hashlib, io, json, tempfile, unittest, zipfile
from pathlib import Path
from tots.native_source_index import index_inventory
from tots.contributions import load_one

class NativeSourceIndexTests(unittest.TestCase):
    def test_selected_and_existing(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); inv=root/'inventory.zip'; refs=['v1/workspace/user_task_1','v1/workspace/user_task_2','v1/workspace/user_task_39']
            fields=['suite','task_id','source_ref','prompt_sha256','prior_development']
            stream=io.StringIO(); w=csv.DictWriter(stream,fieldnames=fields);w.writeheader()
            for ref in refs:w.writerow(dict(suite='workspace',task_id=ref.split('/')[-1],source_ref=ref,prompt_sha256=hashlib.sha256(ref.encode()).hexdigest(),prior_development='unknown'))
            with zipfile.ZipFile(inv,'w') as z:
                z.writestr('summary.json',json.dumps(dict(kind='source_metadata_inventory',package_version='0.1.35',benchmark_version='v1',candidates=3,counts_by_suite={'workspace':3},installed_file_inventory_sha256='a'*64)))
                z.writestr('agentdojo_benign_candidates.csv',stream.getvalue())
            first=root/'first.csv'; second=root/'second.csv'
            self.assertEqual(index_inventory(inv,first,[refs[0]])['indexed'],1)
            result=index_inventory(inv,second,existing=[first]); self.assertEqual(result['existing_skipped'],1)
            rows,_=load_one(second);self.assertEqual([r['prior_development'] for r in rows],['yes','unknown'])
            self.assertFalse(result['study_ready'])
            with self.assertRaises(ValueError):index_inventory(inv,second)
            with self.assertRaises(ValueError):index_inventory(inv,root/'bad.csv',['v1/workspace/user_task_999'])
            self.assertFalse((root/'bad.csv').exists())
