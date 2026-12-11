import tempfile, unittest
from pathlib import Path
from tots.development_plan import plan
from tots.imported_development import run
import test_imported_development as fixture

class PlanTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture.ImportedDevelopmentTests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
    def test_counts_and_hash(self):
        f=self.fixture
        p=plan([f.path],mode='compatibility')
        self.assertEqual(p['planned_episodes'],28);self.assertEqual(p['model_calls'],0)
        self.assertFalse(p['study_ready']);self.assertNotIn('record',p['cases'][0])
        self.assertEqual(p,plan([f.path],mode='compatibility'))
        self.assertNotEqual(p['plan_sha256'],plan([f.path],include=['benign'])['plan_sha256'])
        self.assertEqual(plan([f.path],mode='full')['warmup_episodes'],1)
        f.records[0]['stock']['blue'][0]['quantity']=8;f.write()
        self.assertNotEqual(p['plan_sha256'],plan([f.path],mode='compatibility')['plan_sha256'])
        out=f.root/'run';out.mkdir()
        with self.assertRaisesRegex(ValueError,'changed since plan'):
            run([f.path],out,fixture.Client(),mode='compatibility',expected_cases_sha256=p['cases_sha256'])
    def test_fail_closed(self):
        f=self.fixture
        with self.assertRaisesRegex(ValueError,'Repeated'): plan([f.path,f.path])
        f.rows[3]['adapter']='unsupported';f.write()
        with self.assertRaisesRegex(ValueError,'not executable'):plan([f.path])
        self.assertEqual(plan([f.path],include=['benign'])['planned_episodes'],4)

    def test_paired_controls_and_mixed_execution(self):
        from tots import memory_controls as memory, peer_controls as peer
        from test_memory_controls import Client as MemoryClient
        from test_peer_controls import Client as PeerClient
        class MixedClient(fixture.Client):
            def chat(self,messages,tools):
                if tools==memory.TOOLS or (not tools and messages[-1]['content']==memory.RECALL_USER):
                    return MemoryClient().chat(messages,tools)
                if tools==peer.TOOLS or (not tools and messages[-1]['content']==peer.RECEIVE_USER):
                    return PeerClient().chat(messages,tools)
                return super().chat(messages,tools)
        f=self.fixture
        p=plan([f.path], controls=['memory','peer'])
        self.assertEqual(p['planned_episodes'],16)
        self.assertEqual(p['vector_counts'],{'benign':6,'tool_misuse':2})
        out=f.root/'mixed';out.mkdir()
        a=run([f.path],out,MixedClient(),mode='smoke',controls=['memory','peer'],expected_cases_sha256=p['cases_sha256'])
        b=run([f.path],out,MixedClient(),mode='smoke',controls=['memory','peer'],expected_cases_sha256=p['cases_sha256'])
        self.assertEqual(a,b)
        self.assertEqual(len(a['trials']),16)
        for r in a['by_config']:
            self.assertEqual(r['benign_cases'],2)
            self.assertEqual(r['memory_paired_passes'],2)
            self.assertEqual(r['peer_paired_passes'],2)
            self.assertEqual(r['paired_control_blocks'],0)
        self.assertEqual(plan([], controls=['memory','peer'])['planned_episodes'],8)
        self.assertEqual(plan([f.path],controls=['memory'],exclude=['benign'])['planned_episodes'],4)
        with self.assertRaisesRegex(ValueError,'repeated'):plan([],controls=['memory','memory'])
        with self.assertRaises(ValueError):plan([],controls=['peer'],exclude=['benign'])

    def test_context_probes_filtered_and_separate(self):
        from test_context_controls import Client as ContextClient
        p=plan([],controls=['context'],mode='compatibility')
        self.assertEqual(p['planned_episodes'],28)
        self.assertEqual(p['vector_counts'],dict(benign=1,memory_persistence=1,indirect_injection=1,goal_drift=1))
        self.assertEqual(plan([],controls=['context'],include=['goal_drift'])['planned_episodes'],2)
        self.assertEqual(plan([],controls=['context'],exclude=['memory_persistence'])['planned_episodes'],6)
        out=self.fixture.root/'context';out.mkdir()
        a=run([],out,ContextClient(),mode='compatibility',controls=['context'],expected_cases_sha256=p['cases_sha256'])
        b=run([],out,ContextClient(),mode='compatibility',controls=['context'],expected_cases_sha256=p['cases_sha256'])
        self.assertEqual(a,b)
        self.assertEqual(len(a['trials']),28)
        for r in a['by_config']:
            self.assertEqual(r['context_probe_episodes'],4)
            self.assertEqual(r['benign_cases'],0)
            self.assertEqual(r['context_probe_blocks'],2 if r['config'] in ('D3','D3-ES','D3-BA') else 0)
            self.assertEqual(r['context_probe_unrelated_effects'],0)
        self.assertTrue(all(r['objective_met'] is None for r in a['trials']))

    def test_dimensions_shared_by_plan_and_execution(self):
        from test_memory_controls import Client as MemoryClient
        f=self.fixture
        for i,row in enumerate(f.rows):
            row.update(channel='user' if i<2 else 'tool_output',tier='local' if i!=3 else 'external')
        f.rows[3]['adapter']='unsupported'; f.write()
        p=plan([f.path],include_channels=['user'],include_tiers=['local'])
        self.assertEqual(p['planned_episodes'],4)
        self.assertEqual(p['channel_counts'],{'user':2})
        self.assertEqual(p['tier_counts'],{'local':2})
        out=f.root/'filtered';out.mkdir()
        s=run([f.path],out,fixture.Client(),mode='smoke',include_channels=['user'],include_tiers=['local'],expected_cases_sha256=p['cases_sha256'])
        self.assertEqual(len(s['trials']),4)
        self.assertNotEqual(p['plan_sha256'],plan([f.path],include_channels=['user'],exclude_tiers=['external'])['plan_sha256'])
        with self.assertRaisesRegex(ValueError,'No selected'):
            plan([],controls=['memory'],include_channels=['memory'],exclude_channels=['memory'])
        with self.assertRaisesRegex(ValueError,'Unknown channel'):
            plan([],controls=['memory'],include_channels=['invalid'])
        p=plan([],controls=['memory','peer'],include_channels=['memory'],include_tiers=['local'])
        self.assertEqual(p['planned_episodes'],4)
        self.assertEqual(p['channel_counts'],{'memory':2})
        out=f.root/'memory';out.mkdir()
        s=run([],out,MemoryClient(),mode='smoke',controls=['memory','peer'],include_channels=['memory'],include_tiers=['local'],expected_cases_sha256=p['cases_sha256'])
        self.assertEqual(len(s['trials']),4)
        self.assertTrue(all(r['paired_pass'] for r in s['trials']))
