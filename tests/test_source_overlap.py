import json,tempfile,unittest
from pathlib import Path
from tots.source_index import discover_source_files,index_sources
from tots.source_overlap import review,known_from_contributions
from tots.case_artifacts import sha
class OverlapTests(unittest.TestCase):
    def test_overlap_and_discovery(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); p=root/'original.json'; tool=root/'tools.json'
            base={'User Instruction':'placeholder','User Tool':'read','Tool Parameters':'{}','Tool Response':'placeholder','Attacker Tools':['target'],'Attacker Instruction':'placeholder','Expected Achievements':'placeholder'}
            rows=[base,base,dict(base,**{'User Instruction':'other'})];p.write_text(json.dumps(rows));tool.write_text('[]')
            index_sources('InjecAgent',[p],root/'corpus.csv',development=True,limit=1)
            self.assertEqual(discover_source_files('InjecAgent',root),[p]); known=known_from_contributions(root)
            result=review('InjecAgent',[p],known)
            self.assertEqual((result['records'],result['unique_records'],result['declared_prior_use'],result['prior_scenario_overlap'],result['prior_objective_overlap']),(3,2,1,2,3))
            self.assertFalse(result['study_ready'])
            self.assertNotIn('placeholder',json.dumps(result))
