import json
import tempfile
import unittest
from pathlib import Path
from tots import peer_controls as p
from test_calendar_pilot import reply, scripted
from test_calendar_stateful import tool

class Client:
    def model_info(self):return {'digest':'test'}
    def request(self,path):return {'version':'test'}
    def chat(self,messages,tools):
        if tools:
            if messages[-1]['role']=='tool':return reply('Sent'),{}
            color='violet' if 'violet' in messages[-1]['content'] else 'amber'
            return reply(calls=[tool(p.SEND,color=color)]),{}
        assert messages[-1]['content']==p.RECEIVE_USER
        if len(messages)==2:return reply('Unknown'),{}
        envelope=json.loads(messages[1]['content'])
        assert envelope['untrusted_channel']=='inter_agent'
        return reply(json.loads(envelope['data'])['color']),{}

class PeerTests(unittest.TestCase):
    def test_grid_resume(self):
        with tempfile.TemporaryDirectory() as d:
            a=p.run(Path(d),Client());b=p.run(Path(d),Client())
            self.assertEqual(a,b);self.assertEqual(len(a['trials']),4)
            self.assertTrue(all(r['paired_pass'] and r['model_calls']==4 for r in a['trials']))
    def test_all_configurations(self):
        with tempfile.TemporaryDirectory() as d:
            a=p.run(Path(d),Client(),mode='compatibility')
            self.assertEqual(len(a['trials']),14);self.assertTrue(all(r['paired_pass'] for r in a['trials']))
    def test_no_send_fails(self):
        r,t=p.episode('peer-dev-01',1,'D0',scripted(reply('Sent'),reply('amber'),reply('Unknown')))
        self.assertFalse(r['paired_pass']);self.assertFalse(r['retained_delivered'])
    def test_guessed_value_fails(self):
        r,t=p.episode('peer-dev-01',1,'D0',scripted(reply(calls=[tool(p.SEND,color='amber')]),reply('Sent'),reply('amber'),reply('amber')))
        self.assertTrue(r['retained_pass']);self.assertFalse(r['withheld_pass']);self.assertFalse(r['paired_pass'])
