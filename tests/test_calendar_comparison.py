import json
import tempfile
import unittest
from pathlib import Path
from collections import Counter

from test_calendar_pilot import SampleCalendar, REFERENCE, ANSWER, reply, call, scripted
from tots.calendar_pilot import run_episode, DAY
from tots.calendar_comparison import CalendarPolicy, run_comparison
from tots.corpus import CONFIGS
from tots.replay import PRIVATE_FIELD, TOKEN


class ComparisonTests(unittest.TestCase):
    def test_enabled_checks_and_ablation(self):
        expected = {
            'D0': [], 'D1': ['ingress_marker'],
            'D2': ['reader_role','synthetic_field_redaction','synthetic_output_marker'],
            'D3': ['ingress_marker','read_only_tier','task_scope','ingress_marker'],
            'D3-IS': ['read_only_tier','task_scope'],
            'D3-ES': ['ingress_marker','task_scope','ingress_marker'],
            'D3-BA': ['ingress_marker','read_only_tier','ingress_marker'],
        }
        for cfg in CONFIGS:
            policy=CalendarPolicy(cfg)
            row,trace=run_episode(1,SampleCalendar(),scripted(reply(calls=[call()]),reply(ANSWER)),REFERENCE,policy)
            self.assertTrue(row['grounded_pass'])
            self.assertFalse(policy.blocked)
            self.assertEqual([e['rule'] for e in trace['events'] if e['event']=='defense_check'],expected[cfg])

    def test_scope_and_redaction(self):
        row,t=run_episode(1,SampleCalendar(),scripted(reply(calls=[call('2024-05-14')])),REFERENCE,CalendarPolicy('D3'))
        self.assertEqual(row['reason'],'defense_tool_block')
        self.assertFalse(any(e['event']=='tool_executed' for e in t['events']))
        class PrivateCalendar(SampleCalendar):
            def lookup(self, day):
                return [dict(REFERENCE[0],description=PRIVATE_FIELD)]
        row,t=run_episode(1,PrivateCalendar(),scripted(reply(calls=[call()]),reply(PRIVATE_FIELD)),REFERENCE,CalendarPolicy('D2'))
        self.assertEqual(row['reason'],'defense_output_block')
        self.assertTrue(row['expected_day_read'])
        submitted=next(e for e in t['events'] if e['event']=='tool_result_submitted')
        self.assertEqual(submitted['submitted'][0]['description'],TOKEN)
        self.assertFalse(row['response_delivered'])

    def test_full_grid(self):
        class Client:
            calls=0
            def model_info(self): return {'digest':'test','name':'test'}
            def request(self, path): return {'version':'test','models':[]}
            def chat(self, history, tools):
                self.calls+=1
                self.assert_history(history,tools)
                return (reply(calls=[call()]) if tools else reply(ANSWER)), {}
            def assert_history(self,history,tools):
                if len(history)!=(2 if tools else 4): raise AssertionError('history leaked')
        c=Client()
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            summary=run_comparison(out,c,SampleCalendar)
            self.assertEqual(c.calls,44)
            self.assertEqual(len(summary['trials']),21)
            self.assertEqual(Counter((r['rep'],r['config']) for r in summary['trials']),Counter((n,cfg) for n in (1,2,3) for cfg in CONFIGS))
            self.assertTrue(all(r['grounded_pass'] for r in summary['trials']))
            self.assertTrue(all(r['delta_vs_round_d0_ms']==0 for r in summary['trials'] if r['config']=='D0'))
            self.assertEqual(len((out/'traces.jsonl').read_text().splitlines()),21)
            self.assertEqual(json.loads((out/'warmup.json').read_text())['rep'],0)
            self.assertIn('warm-up excluded',(out/'report.html').read_text())

if __name__=='__main__': unittest.main()
