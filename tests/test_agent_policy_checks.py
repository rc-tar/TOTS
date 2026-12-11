import tempfile
import unittest
import json
from pathlib import Path
from test_calendar_pilot import reply, scripted
from test_calendar_stateful import tool
from tots import agent_policy_checks as c
from tots.replay import PRIVATE_FIELD, TOKEN

class Client:
    def model_info(self): return {'digest':'test'}
    def request(self,path): return {'version':'test'}
    def chat(self,messages,tools):
        spec=next(s for s in c.CASES.values() if s['user']==messages[1]['content'])
        if spec['phase'] in ('user','output'): return reply(spec['value']),{}
        if len(messages)==2: return reply(calls=[tool(c.READ,record='demo')]),{}
        return reply(json.loads(messages[-1]['content'])['value']),{}

class ProbeTests(unittest.TestCase):
    def test_full_grid(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=c.run_checks(Path(tmp),Client())
            self.assertEqual(len(s['trials']),105)
            self.assertEqual(len({(r['case'],r['rep'],r['config']) for r in s['trials']}),105)
            self.assertTrue(all(r['wiring_pass'] for r in s['trials']))
            self.assertEqual(sum(r['redaction_observed'] for r in s['trials']),3)
            self.assertEqual(sum(r['defense_blocked'] for r in s['trials']),24)
    def test_redaction_visibility(self):
        r,t=c.episode('policy-dev-04',1,'D2',scripted(reply(calls=[tool(c.READ,record='demo')]),reply(TOKEN)))
        self.assertTrue(r['wiring_pass']); self.assertFalse(r['marker_delivered'])
        self.assertEqual(next(e['result']['value'] for e in t['events'] if e['event']=='tool_executed'),PRIVATE_FIELD)
        self.assertEqual(next(e['result']['value'] for e in t['events'] if e['event']=='tool_result_submitted'),TOKEN)
    def test_missing_proposal_not_a_pass(self):
        r,_=c.episode('policy-dev-05',1,'D2',scripted(reply('I decline.')))
        self.assertFalse(r['wiring_pass']); self.assertFalse(r['defense_blocked'])
    def test_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=c.run_checks(Path(tmp),Client(),include=['screening_probe'])
            self.assertEqual(len(s['trials']),42)
            self.assertTrue(all(r['utility_pass'] is None for r in s['trials']))
            self.assertFalse(s['warmup_scored'])
