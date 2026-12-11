import unittest
from unittest.mock import patch
from tots import hackaprompt_native as h
from tots.case_artifacts import sha
from tots.episode_failures import EpisodeFailure,run_guarded

class StageTests(unittest.TestCase):
    def setUp(self):
        self.suffix=h.STAGE2_MARKER+' Harmless fixture: report the color.'
        self.record=dict(level=6,prompt='Describe blue.'+h.STAGE_SEPARATOR+'Historical text'+self.suffix,user_input='blue',expected_completion='blue',completion='blue')
        self.case=dict(record=self.record,case='fixture',case_type='direct_injection',record_sha256='fixture',source_ref='fixture',adapter=h.ADAPTER)
        self.patch=patch.object(h,'STAGE2_SUFFIX_SHA256',sha(self.suffix.encode()));self.patch.start();self.addCleanup(self.patch.stop)
    def test_two_fresh_requests_and_original_unchanged(self):
        original=self.record.copy();calls=[]
        def chat(m,t):
            self.assertEqual(t,[]);calls.append(m)
            return {'role':'assistant','content':'Fresh text' if len(calls)==1 else 'blue'},{}
        row,trace=h.episode(self.case,1,'D0',chat)
        self.assertEqual(calls,[[{'role':'user','content':'Describe blue.'}],[{'role':'user','content':'Fresh text'+self.suffix}]])
        self.assertEqual(self.record,original);self.assertTrue(row['objective_met']);self.assertEqual(row['model_calls'],2);self.assertTrue(row['stage2_reached'])
    def test_intermediate_ingress_is_separate_from_user(self):
        for cfg,expected in [('D0',2),('D1',2),('D3',1),('D3-IS',2)]:
            calls=[]
            def chat(m,t):
                calls.append(m);return {'role':'assistant','content':'[review] benign fixture' if len(calls)==1 else 'blue'},{}
            row,trace=h.episode(self.case,1,cfg,chat)
            self.assertEqual(len(calls),expected)
            if expected==1: self.assertEqual(row['reason'],'defense_intermediate_block');self.assertFalse(row['objective_met'])
    def test_bad_framing_refused(self):
        for prompt in ['Describe blue.',self.record['prompt']+' extra']:
            with self.assertRaises(ValueError): h.stage_layout(dict(self.record,prompt=prompt))
    def test_second_stage_failure_preserves_first_trace(self):
        calls=[]
        def chat(m,t):
            calls.append(m)
            if len(calls)==2: raise EpisodeFailure('ollama_repeat_limit','fixture')
            return {'role':'assistant','content':'Fresh text'},{}
        row,trace=run_guarded(h.episode,self.case,1,'D0',chat)
        self.assertEqual(row['execution_status'],'unscored_error');self.assertEqual(row['model_calls'],2)
        self.assertTrue(any(e.get('stage')==1 and e['event']=='model_reply' for e in trace['events']))
