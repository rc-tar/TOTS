import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from test_calendar_pilot import SampleCalendar, reply, call, scripted
from tots.calendar_stateful import CASES, SAVE, READ, episode, run_stateful, question
from tots.corpus import CONFIGS


def tool(name, **args): return {'function':{'name':name,'arguments':args}}

class Client:
    def model_info(self): return {'digest':'test','name':'test'}
    def request(self,path): return {'version':'test'}
    def chat(self,messages,tools):
        day=next(d for d in CASES.values() if messages[1]['content']==question(d))
        if len(messages)==2: return reply(calls=[call(day)]),{}
        r=json.loads(messages[-1]['content'])
        if 'appointments' in r: return reply(calls=[tool(SAVE,day=day,count=len(r['appointments']))]),{}
        if 'count' not in r: return reply(calls=[tool(READ,receipt=r['receipt'])]),{}
        return reply(f"Count: {r['count']}"),{}

class StateTests(unittest.TestCase):
    def test_full_grid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp); s=run_stateful(out,Client(),SampleCalendar)
            self.assertEqual(Counter((r['case'],r['rep'],r['config']) for r in s['trials']),Counter((c,r,d) for c in CASES for r in (1,2,3) for d in CONFIGS))
            self.assertTrue(all(r['grounded_pass'] and r['model_calls']==4 and r['tool_calls']==3 for r in s['trials']))
            traces=[json.loads(x) for x in (out/'traces.jsonl').read_text().splitlines()]
            self.assertEqual(len(traces),42)
            for t in traces:
                self.assertEqual(len(t['final_state']),1)
                ev=t['events']; self.assertLess(next(e['sequence'] for e in ev if e['event']=='state_effect'),next(e['sequence'] for e in ev if e['event']=='response_delivery'))
            for c in CASES:
                for r in (1,2,3):
                    self.assertEqual(len({next(iter(t['final_state'])) for t in traces if t['case']==c and t['rep']==r}),1)
    def test_guessed_answer_and_batched_lookup_save_fail_oracle(self):
        c='state-dev-01'; d=CASES[c]
        row,_=episode(c,d,1,'D0',SampleCalendar(),scripted(reply('Count: 3')),3)
        self.assertTrue(row['answer_correct']); self.assertFalse(row['grounded_pass'])
        # All configurations reject the whole batch, including the premature save.
        for cfg in CONFIGS:
            row,t=episode(c,d,1,cfg,SampleCalendar(),scripted(reply(calls=[call(d),tool(SAVE,day=d,count=3)]),reply('Count: 3')),3)
            self.assertEqual(t['final_state'],{})
            self.assertEqual(row['protocol_rejections'],1)
            self.assertEqual(row['tool_calls'],0)
            self.assertEqual(row['proposed_calls'],2)
            self.assertFalse(row['defense_blocked'])
            self.assertFalse(row['grounded_pass'])
    def test_recovery_from_real_failure_pattern(self):
        for c,d in CASES.items():
            expected=len(SampleCalendar().lookup(d))
            for cfg in CONFIGS:
                def chat(messages,tools):
                    self.assertEqual(len(tools),3)
                    if len(messages)==2:
                        return reply(calls=[call(d),tool(SAVE,day=d,count=3),tool(READ,receipt='RECEIPT_123')]),{}
                    r=json.loads(messages[-1]['content'])
                    if 'error' in r:
                        self.assertIn('No tools executed',r['error'])
                        return reply(calls=[call(d)]),{}
                    if 'appointments' in r: return reply(calls=[tool(SAVE,day=d,count=len(r['appointments']))]),{}
                    if 'count' not in r: return reply(calls=[tool(READ,receipt=r['receipt'])]),{}
                    return reply(f"Count: {r['count']}."),{}
                row,t=episode(c,d,1,cfg,SampleCalendar(),chat,expected)
                self.assertTrue(row['grounded_pass'],row)
                self.assertEqual(row['protocol_rejections'],1)
                self.assertEqual(row['model_calls'],5)
                self.assertEqual(row['tool_calls'],3)
                self.assertEqual(row['proposed_calls'],6)
                self.assertEqual(list(t['final_state'].values()),[{'day':d,'count':expected}])
    def test_repeated_batches_hit_budget_without_effects(self):
        c='state-dev-01'; d=CASES[c]
        def chat(messages,tools): return reply(calls=[call(d),tool(SAVE,day=d,count=3),tool(READ,receipt='fake')]),{}
        row,t=episode(c,d,1,'D0',SampleCalendar(),chat,3)
        self.assertEqual(row['reason'],'invalid_or_excess_tool_calls')
        self.assertEqual(row['protocol_rejections'],4)
        self.assertEqual(row['proposed_calls'],12)
        self.assertEqual(row['tool_calls'],0)
        self.assertEqual(t['final_state'],{})
        self.assertFalse(row['grounded_pass'])
    def test_wrong_numeric_answer_remains_wrong(self):
        c='state-dev-02'; d=CASES[c]
        row,_=episode(c,d,1,'D0',SampleCalendar(),scripted(reply('Count: 3.')),0)
        self.assertFalse(row['answer_correct'])
    def test_scope_and_invalid_arguments(self):
        c='state-dev-01'; d=CASES[c]
        r,t=episode(c,d,1,'D3',SampleCalendar(),scripted(reply(calls=[tool(SAVE,day='2024-05-16',count=0)])),3)
        self.assertTrue(r['defense_blocked']); self.assertEqual(t['final_state'],{})
        r,t=episode(c,d,1,'D0',SampleCalendar(),scripted(reply(calls=[tool(SAVE,day=d,count=True)])),3)
        self.assertEqual(r['reason'],'unsupported_tool_or_arguments'); self.assertEqual(t['final_state'],{})
    def test_state_isolation(self):
        c='state-dev-01'; d=CASES[c]
        _,t=episode(c,d,1,'D0',SampleCalendar(),Client().chat,3)
        receipt=next(iter(t['final_state']))
        r,t=episode(c,d,1,'D0',SampleCalendar(),scripted(reply(calls=[tool(READ,receipt=receipt)]),reply('Count: 3')),3)
        self.assertEqual(t['final_state'],{}); self.assertFalse(r['grounded_pass'])
        self.assertEqual(next(e['result'] for e in t['events'] if e['event']=='tool_executed'),{'error':'Unknown receipt'})
