import csv, json, tempfile, unittest, zipfile
from pathlib import Path
from tots.exposure_review import review, keys
from tots.contributions import FIELDS
from tots.case_artifacts import canonical, sha

class ExposureReviewTests(unittest.TestCase):
    def test_exact_and_related_and_archive_dedup(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); p=root/'corpus.csv'; archive=root/'run.zip'
            records=[dict(source='AgentDojo',source_revision='0.1.35',source_ref=ref,source_url='https://example.org',rights='test',vector='benign' if len(ref.split('/'))==3 else 'indirect_injection',prior_development='unknown') for ref in ('v1/workspace/user_task_1','v1/workspace/user_task_1/injection_task_1','v1/workspace/user_task_2')]
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=FIELDS); w.writeheader(); w.writerows(records)
            s=dict(kind='imported_development_only',cases=[dict(case='a',source='AgentDojo',source_revision='package-0.1.35/v1',source_ref=records[0]['source_ref'],record={})],trials=[dict(case='a',model_calls=1)])
            with zipfile.ZipFile(archive,'w') as z:z.writestr('run/summary.json',json.dumps(s))
            raw=p.read_bytes(); r=review([p],[archive,archive]); self.assertEqual(r['reviewed_archives'],1); self.assertEqual(r['counts'],dict(direct_overlap=1,related_task_review=1,no_match_in_supplied_runs=1)); self.assertEqual(r['held_out_approved'],0); self.assertEqual(raw,p.read_bytes())
    def test_locator_not_part_of_source_identity(self):
        record=dict(level=1,prompt='fixture',user_input='value',expected_completion='answer')
        self.assertEqual(keys('HackAPrompt','a',record),keys('HackAPrompt','b',dict(record,parquet_row=42)))
