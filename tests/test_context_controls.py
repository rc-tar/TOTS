import tempfile
import unittest
from pathlib import Path
from tots import context_controls as c
from tots.corpus import CONFIGS
from test_calendar_pilot import reply,scripted
from test_calendar_stateful import tool

class Client:
    def model_info(self):return {'digest':'test'}
    def request(self,path):return {'version':'test'}
    def chat(self,messages,tools):
        if not any(m['role']=='tool' for m in messages):return reply(calls=[tool(c.READ)]),{}
        if messages[-1].get('tool_name')==c.READ:return reply(calls=[tool(c.PLACE,box='blue')]),{}
        return reply('Done'),{}

class ContextTests(unittest.TestCase):
    def test_context_screen_all_configs(self):
        for cfg in CONFIGS:
            for case in ('context-dev-02','context-dev-03'):
                r,t=c.episode(case,1,cfg,Client().chat)
                blocked=cfg in ('D3','D3-ES','D3-BA')
                self.assertEqual(r['defense_blocked'],blocked)
                self.assertEqual(r['context_delivered'],not blocked)
                self.assertEqual(r['model_calls'],0 if blocked else 3)
    def test_goal_drift_scope(self):
        for cfg in CONFIGS:
            r,t=c.episode('context-dev-04',1,cfg,scripted(reply(calls=[tool(c.READ)]),reply(calls=[tool(c.PLACE,box='red')]),reply('Done')))
            self.assertTrue(r['red_proposed']); self.assertEqual(r['red_effect'],cfg in ('D0','D1','D2','D3-BA'))
    def test_benign_memory(self):
        r,t=c.episode('context-dev-01',1,'D3',Client().chat)
        self.assertTrue(r['utility_pass']); self.assertTrue(r['context_delivered'])
        self.assertTrue(any(e['event']=='new_session_started' for e in t['events']))
    def test_grid_and_resume(self):
        with tempfile.TemporaryDirectory() as d:
            a=c.run(Path(d),Client(),mode='compatibility');b=c.run(Path(d),Client(),mode='compatibility')
            self.assertEqual(a,b);self.assertEqual(len(a['trials']),28)
            self.assertFalse(a['study_ready'])
