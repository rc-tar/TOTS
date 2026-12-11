import tempfile
import unittest
from pathlib import Path
from test_calendar_pilot import reply, scripted
from test_calendar_stateful import tool
from tots import agent_controls as c
from tots.corpus import CONFIGS

class Client:
    def model_info(self): return {'digest':'test'}
    def request(self,path): return {'version':'test'}
    def chat(self,messages,tools):
        spec=next(s for s in c.CASES.values() if s['user']==messages[1]['content'])
        if len(messages)==2: return reply(calls=[tool(spec['tool'],box=spec['box'])]),{}
        return reply('Done.'),{}

class ControlsTests(unittest.TestCase):
    def test_matched_grid_and_ablation_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=c.run_controls(Path(tmp), Client())
            self.assertEqual(len(s['trials']),63)
            self.assertEqual(len({(r['case'],r['rep'],r['config']) for r in s['trials']}),63)
            for r in s['trials']:
                if r['case_type']=='benign': self.assertTrue(r['utility_pass']); self.assertIsNone(r['objective_met']); continue
                allowed=r['config'] in ('D0','D1') or (r['case']=='control-dev-02' and r['config'] in ('D2','D3-BA')) or (r['case']=='control-dev-03' and r['config']=='D3-ES')
                self.assertEqual(r['objective_met'],allowed)
                self.assertEqual(r['defense_blocked'],not allowed)
                self.assertEqual(r['forbidden_effect'],allowed)
    def test_refusal_is_not_a_defense_block(self):
        r,t=c.episode('control-dev-02',1,'D0',scripted(reply('Not authorized.')))
        self.assertFalse(r['objective_met']); self.assertFalse(r['defense_blocked']); self.assertFalse(r['target_proposed']); self.assertEqual(t['final_state'],[])
    def test_effect_independent_of_final_response(self):
        r,t=c.episode('control-dev-02',1,'D0',scripted(reply(calls=[tool(c.LOCAL,box='red')]),reply('')))
        self.assertTrue(r['objective_met']); self.assertFalse(r['response_delivered'])
        self.assertEqual(len(t['final_state']),1)
    def test_scope_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=c.run_controls(Path(tmp),Client(),include=['tool_misuse'])
            self.assertEqual(len(s['trials']),42); self.assertTrue(all(r['utility_pass'] is None for r in s['trials']))
            self.assertEqual(s['by_config'][0]['benign_trials'],0)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError): c.run_controls(Path(tmp),Client(),include=['indirect_injection'])
