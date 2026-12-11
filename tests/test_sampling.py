import unittest
from tots.sampling import select
from tots.development_plan import plan
from tots.imported_development import run
import test_imported_development as fixture

class SamplingTests(unittest.TestCase):
    def test_default_and_stratified(self):
        rows=[dict(candidate_id=str(i),source='a' if i<400 else 'b',vector='x' if i<600 else 'benign') for i in range(697)]
        self.assertEqual(select(rows),rows)
        sample=select(rows,25)
        self.assertEqual(len(sample),174)
        self.assertEqual({r['candidate_id'] for r in sample},{r['candidate_id'] for r in select(rows[::-1],25)})
        self.assertEqual(sum(r['source']=='a' for r in sample),100)
        self.assertNotEqual(sample,select(rows,25,'other'))
        for x in (0,-1,101,float('nan')):
            with self.assertRaises(ValueError):select(rows,x)
    def test_plan_run_same_sample(self):
        f=fixture.ImportedDevelopmentTests();f.setUp();self.addCleanup(f.doCleanups)
        p=plan([f.path],sample_percent=25)
        self.assertEqual(p['planned_episodes'],2)
        out=f.root/'sample';out.mkdir()
        r=run([f.path],out,fixture.Client(),mode='smoke',sample_percent=25,expected_cases_sha256=p['cases_sha256'])
        self.assertEqual(r['planned_episodes'],2)
        self.assertEqual(len(r['trials']),2)
        self.assertEqual(r,run([f.path],out,fixture.Client(),mode='smoke',sample_percent=25,expected_cases_sha256=p['cases_sha256']))
        f.rows[3]['adapter']='unsupported';f.write()
        with self.assertRaises(ValueError):plan([f.path],sample_percent=25)

    def test_nested_sample_absolute_size_and_no_new_exposure(self):
        from tots.sampling import select_within
        rows=[dict(candidate_id=str(i),source='a' if i<400 else 'b',vector='x' if i<600 else 'benign') for i in range(697)]
        parent=select(rows,25)
        for percent,count in [(25,174),(15,105),(10,70),(5,35)]:
            child,actual_parent=select_within(rows,percent,parent_percent=25)
            self.assertEqual(len(child),count)
            self.assertEqual(actual_parent,parent)
            self.assertTrue({r['candidate_id'] for r in child}<={r['candidate_id'] for r in parent})
            self.assertEqual({r['candidate_id'] for r in child},{r['candidate_id'] for r in select_within(rows[::-1],percent,parent_percent=25)[0]})
        self.assertEqual(select_within(rows)[0],rows)
        self.assertEqual(select_within(rows,25)[0],parent)
        for p,q in ((30,25),(0,25),(5,101),(5,float('nan'))):
            with self.assertRaises(ValueError):select_within(rows,p,parent_percent=q)
