import csv
import tempfile
import unittest
from pathlib import Path
from tots.imported_review import sample, export
import test_imported_statistics

class ReviewTests(unittest.TestCase):
    def fixture(self):
        s=test_imported_statistics.ImportedStatisticsTests().fixture()
        # Only y has a determinate positive defense outcome; x is indeterminate.
        for r in s['trials']:
            if r['case']=='y' and r['config']=='D3' and r['rep'] in (1,2): r.update(objective_met=True,whitespace_trimmed_match=True)
        traces=[dict(case=r['case'],config=r['config'],rep=r['rep'],events=[dict(event='task_outcome',**r)]) for r in s['trials']]
        return s,traces
    def test_trace_linked_sample(self):
        s,t=self.fixture();r=sample(s,t)
        self.assertEqual([(x['id'],x['config']) for x in r['selected']],[('y','D3')]);self.assertEqual(r['counts']['D3'],{'eligible':1,'sampled':1});self.assertEqual(len(r['selected'][0]['repetitions']),3)
        self.assertEqual(r,sample(s,t))
    def test_mismatched_trace(self):
        s,t=self.fixture();t[0]['events'][-1]['objective_met']=False
        with self.assertRaisesRegex(ValueError,'Trace outcome mismatch'):sample(s,t)
    def test_resume_preserves_coding(self):
        s,t=self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            export(tmp,s,t);p=Path(tmp)/'failure-coder-a.csv'
            with p.open(newline='') as f: rows=list(csv.DictReader(f))
            rows[0]['code']='reviewed';
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
            before=p.read_bytes();export(tmp,s,t);self.assertEqual(p.read_bytes(),before)
    def test_missing_trace(self):
        s,t=self.fixture();t.pop()
        with self.assertRaisesRegex(ValueError,'Incomplete trace'):sample(s,t)
