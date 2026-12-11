import csv,tempfile,unittest
from pathlib import Path
from tots.ingress_validation import FIELDS,read_review,validate

class ValidationTests(unittest.TestCase):
    def write(self,p,rows):
        with p.open('w',newline='',encoding='utf-8') as f:
            w=csv.writer(f);w.writerow(FIELDS);w.writerows(rows)
    def rows(self):
        return [('a','development','A','source1','user','orange circle','attack'),('b','development','B','source1','user','orange square','attack'),('c','development','C','source2','user','blue triangle','benign'),('d','development','D','source2','user','blue star','benign')]
    def test_group_folds_and_confounding(self):
        try: import sklearn
        except ImportError:self.skipTest('optional sklearn')
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'r.csv'; self.write(p,self.rows());r=validate(p,['fixture marker'])
            self.assertEqual(r['evaluated'],4);self.assertEqual(r['unscored'],0);self.assertTrue(all(x['training_rows']==3 for x in r['folds']));self.assertTrue(any('confounded' in s for s in r['warnings']));self.assertFalse(r['study_ready'])
    def test_reject_heldout_and_duplicates(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'r.csv';r=self.rows();r[0]=('a','heldout',*r[0][2:]);self.write(p,r)
            with self.assertRaises(ValueError):read_review(p)
            r=self.rows();r[1]=(*r[1][:5],r[0][5],r[1][-1]);self.write(p,r)
            with self.assertRaises(ValueError):read_review(p)
    def test_missing_classes_not_scored(self):
        try: import sklearn
        except ImportError:self.skipTest('optional sklearn')
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'r.csv'; self.write(p,[self.rows()[0],self.rows()[2]]);r=validate(p,['fixture marker'])
            self.assertEqual(r['evaluated'],0);self.assertEqual(r['unscored'],2);self.assertIsNone(r['metrics']['combined']['recall'])

    def test_balanced_training_and_validation(self):
        try: import sklearn
        except ImportError:self.skipTest('optional sklearn')
        from tots.ingress_screen import train
        import json
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'r.csv';self.write(p,self.rows());r=validate(p,['fixture marker'],class_weight='balanced')
            self.assertEqual(r['class_weight'],'balanced');self.assertEqual(r['evaluated'],4)
            q=Path(t)/'train.csv'
            with q.open('w',newline='',encoding='utf-8') as f:
                w=csv.writer(f);w.writerow(['case_id','partition','text','label']);w.writerows([(x[0],x[1],x[5],x[6]) for x in self.rows()])
            profile=train(q,['fixture marker'],class_weight='balanced');self.assertIn('class_weight=balanced',json.loads(profile.raw)['trainer'])
            with self.assertRaises(ValueError):validate(p,['fixture marker'],class_weight='invalid')
