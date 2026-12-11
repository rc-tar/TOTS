import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from distribution_run import model_client, stage_parts, approved_plan, combine
from tots.native_drive import DriveOllama
import windows_candidate_development as cli


def summary(cid):
    case=dict(case=cid,adapter='agentdojo_native',case_type='benign',record_sha256=cid)
    return dict(kind='imported_development_only',suite_version='test',mode='smoke',configurations=['D0','D3'],repetitions=1,model={'digest':'fixture'},server_version='test',model_options={'num_predict':640},source_hashes={},ingress_profile=None,ingress_profile_data=None,warmup_scored=False,cases=[case],trials=[dict(case=cid,config=c,rep=1,adapter='agentdojo_native',record_sha256=cid,upstream_utility=True,utility_pass=True) for c in ['D0','D3']],planned_episodes=2,limitations=[])

class DistributionRunTests(unittest.TestCase):
    def test_default_model_and_plan_fingerprint(self):
        before=dict(DriveOllama.options)
        self.assertEqual(model_client().options,dict(before,num_predict=640))
        self.assertEqual(DriveOllama.options,before)
        self.assertNotEqual(approved_plan({},model_client().options)['plan_sha256'],approved_plan({},model_client(320).options)['plan_sha256'])

    def test_nested_milestones(self):
        rows=[dict(candidate_id=str(i),source='AgentDojo',vector='benign') for i in range(25)]
        review=dict(selected=rows,sampling=dict(percent=25,eligible=100))
        mapped={'fixture.csv':[(r['candidate_id'],{}) for r in rows]}
        parts=stage_parts(review,mapped,[5,10],'fixture')
        ids=[set(x[3]) for x in parts]
        self.assertEqual([len(s) for s in ids],[5,5,15])
        self.assertEqual(set.union(*ids),set(str(i) for i in range(25)))
        self.assertEqual(sum(map(len,ids)),len(set.union(*ids)))
        self.assertEqual(parts,stage_parts(review,mapped,[5,10],'fixture'))
        for bad in ([10,5],[10,10],[25],[0],[float('nan')]):
            with self.assertRaises(ValueError): stage_parts(review,mapped,bad,'fixture')

    def test_combined_validation(self):
        a,b=summary('a'),summary('b')
        self.assertEqual(combine([a,b])['planned_episodes'],4)
        with self.assertRaises(ValueError): combine([a,a])
        b['model_options']={'num_predict':320}
        with self.assertRaisesRegex(ValueError,'model_options'): combine([a,b])
        b=summary('b'); b['trials'].pop()
        with self.assertRaises(ValueError): combine([a,b])

    def test_explicit_corpus_required(self):
        with self.assertRaises(SystemExit): cli.main([])

    def test_audit_no_inference_even_if_nothing_mapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            review=dict(selected_candidates=1,scope_sha256='f'*64,sampling={'percent':100})
            excluded=[dict(candidate_id='unsupported',reason='no adapter')]
            with patch.object(cli,'ROOT',root),patch.object(cli,'capture',return_value={}),patch.object(cli,'load_one',return_value=([],'')),patch.object(cli,'mappings',return_value=(review,{},excluded)),patch.object(cli,'materialize',return_value=([],[])),patch.object(cli,'run') as run,patch.object(cli,'plan') as plan:
                cli.main(['--corpus','fixture.csv','--audit-only'])
                run.assert_not_called(); plan.assert_not_called()
            audit=json.loads(next(root.glob('candidate-development-run-*/compatibility-audit.json')).read_text())
            self.assertEqual(audit['excluded'],excluded)
            self.assertEqual(audit['model_calls'],0)
