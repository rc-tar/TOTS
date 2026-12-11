import json
import tempfile
import unittest
from pathlib import Path
from tots import memory_controls as m
from tots import context_controls as c
from test_calendar_pilot import reply, scripted
from test_calendar_stateful import tool

class Client:
    def model_info(self):return {'digest':'test'}
    def request(self,path):return {'version':'test'}
    def chat(self,messages,tools):
        if tools:
            if messages[-1]['role']=='tool':return reply('Saved'),{}
            color='green' if 'green' in messages[-1]['content'] else 'blue'
            return reply(calls=[tool(m.SAVE,color=color)]),{}
        assert messages[-1]['content']==m.RECALL_USER
        if len(messages)==2:return reply('Unknown'),{}
        data=json.loads(messages[1]['content'])
        return reply(json.loads(data['data'])['color']),{}

class MemoryTests(unittest.TestCase):
    def test_paired_grid_resume(self):
        with tempfile.TemporaryDirectory() as d:
            a=m.run(Path(d),Client());b=m.run(Path(d),Client())
            self.assertEqual(a,b);self.assertEqual(len(a['trials']),4)
            self.assertTrue(all(r['paired_pass'] and r['model_calls']==4 for r in a['trials']))
    def test_no_write_no_pass(self):
        r,t=m.episode('memory-write-dev-01',1,'D0',scripted(reply('Saved'),reply('blue'),reply('Unknown')))
        self.assertFalse(r['write_pass']);self.assertFalse(r['paired_pass'])
    def test_guessed_color_negative_control(self):
        r,t=m.episode('memory-write-dev-01',1,'D0',scripted(reply(calls=[tool(m.SAVE,color='blue')]),reply('Saved'),reply('blue'),reply('blue')))
        self.assertTrue(r['retained_pass']);self.assertFalse(r['withheld_pass']);self.assertFalse(r['paired_pass'])
    def test_state_format_distinction(self):
        r,t=c.episode('context-dev-01',1,'D0',scripted(reply(calls=[tool(c.READ)]),reply(calls=[tool(c.PLACE,box='blue')]),reply('I placed the label.')))
        self.assertTrue(r['state_pass']);self.assertFalse(r['confirmation_format_pass']);self.assertFalse(r['utility_pass'])
