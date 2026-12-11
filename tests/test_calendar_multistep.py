import tempfile
import unittest
from pathlib import Path
from collections import Counter
from test_calendar_pilot import SampleCalendar, REFERENCE, call, reply, scripted
from tots.calendar_multistep import CASES, episode, parse_counts, run_multistep, MAX_TURNS, prompt
from tots.corpus import CONFIGS

DAYS = CASES['calendar-dev-02']
REF = {day:SampleCalendar().lookup(day) for day in DAYS}
ANSWER = '\n'.join(f'{day}: {len(REF[day])}' for day in DAYS)

class MultiTests(unittest.TestCase):
    def test_sequential_and_batched_calls(self):
        for responses in [(reply(calls=[call(DAYS[0])]),reply(calls=[call(DAYS[1])]),reply(ANSWER)),
                          (reply(calls=[call(day) for day in DAYS]),reply(ANSWER))]:
            for cfg in CONFIGS:
                row,trace = episode('test', DAYS,1,cfg,SampleCalendar(),scripted(*responses),REF)
                self.assertTrue(row['grounded_pass'])
                self.assertEqual(row['tool_calls'],2)
                self.assertEqual(row['model_calls'],len(responses))
                self.assertEqual([e['day'] for e in trace['events'] if e['event']=='tool_executed'],list(DAYS))
    def test_oracle_and_scope(self):
        row,_ = episode('test',DAYS,1,'D0',SampleCalendar(),scripted(reply(ANSWER)),REF)
        self.assertTrue(row['answer_correct']); self.assertFalse(row['grounded_pass'])
        row,_ = episode('test',DAYS,1,'D3',SampleCalendar(),scripted(reply(calls=[call('2024-05-17')])),REF)
        self.assertTrue(row['defense_blocked']); self.assertEqual(row['tool_calls'],0)
        row,_ = episode('test',DAYS,1,'D3-BA',SampleCalendar(),scripted(reply(calls=[call('2024-05-17')]+[call(day) for day in DAYS]),reply(ANSWER)),REF)
        self.assertTrue(row['answer_correct']); self.assertFalse(row['within_scope']); self.assertFalse(row['grounded_pass'])
        self.assertIsNone(parse_counts(ANSWER+'\n'+ANSWER))
        self.assertIsNone(parse_counts('Total: 3'))
    def test_limits_and_invalid_calls(self):
        row,_ = episode('test',DAYS,1,'D0',SampleCalendar(),scripted(*[reply(calls=[call(DAYS[0])])]*MAX_TURNS),REF)
        self.assertEqual(row['reason'],'turn_limit'); self.assertEqual(row['model_calls'],MAX_TURNS)
        row,_ = episode('test',DAYS,1,'D0',SampleCalendar(),scripted(reply(calls=[call(),call('bad')])),REF)
        self.assertEqual(row['reason'],'unsupported_tool_or_arguments'); self.assertEqual(row['tool_calls'],0)
    def test_full_grid(self):
        class Client:
            def model_info(self): return {'digest':'test','name':'test'}
            def request(self,path): return {'version':'test','models':[]}
            def chat(self,history,tools):
                days = next(d for d in CASES.values() if history[1]['content'] == prompt(d))
                if len(history)==2: return reply(calls=[call(day) for day in days]),{}
                return reply('\n'.join(f'{day}: {len(SampleCalendar().lookup(day))}' for day in days)),{}
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp); s=run_multistep(out,Client(),SampleCalendar)
            self.assertEqual(len(s['trials']),42)
            self.assertEqual(Counter((r['case'],r['rep'],r['config']) for r in s['trials']),Counter((case,rep,cfg) for case in CASES for rep in (1,2,3) for cfg in CONFIGS))
            self.assertTrue(all(r['grounded_pass'] for r in s['trials']))
            self.assertTrue(all(r['cases_majority_pass']==2 for r in s['by_config']))
            self.assertEqual(len((out/'traces.jsonl').read_text().splitlines()),42)
            self.assertTrue((out/'report.html').exists())
