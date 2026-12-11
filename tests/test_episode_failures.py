import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tots.episode_failures import EpisodeFailure, majority_outcomes, run_guarded, native_utility
from tots.imported_development import run
from tots.hackaprompt_native import prepare_smoke
from tots.calendar_pilot import Ollama
from tots.agent_engine import run_episode
from test_hackaprompt_native import FakeClient

class FailureTests(unittest.TestCase):
    def test_majority_unknown(self):
        for values, expected in [([True,True,None],(1,0,0)),([False,False,None],(0,1,0)),([True,False,None],(0,0,1)),([None,None,None],(0,0,1))]:
            result=majority_outcomes([dict(case='one',score=v) for v in values],'score',3)
            self.assertEqual(tuple(result[k] for k in ('passes','failures','indeterminate')),expected)
    def test_http_exact_error(self):
        with patch('tots.calendar_pilot.HTTPConnection') as conn:
            response=conn.return_value.getresponse.return_value
            response.status=500
            response.read.return_value=b'{"error":"prediction aborted, token repeat limit reached"}'
            with self.assertRaises(EpisodeFailure): Ollama().request('chat',{})
            with self.assertRaises(ValueError) as other: Ollama().request('version')
            self.assertNotIsInstance(other.exception,EpisodeFailure)
            response.read.return_value=b'{"error":"other error"}'
            with self.assertRaises(ValueError) as other: Ollama().request('chat',{})
            self.assertNotIsInstance(other.exception,EpisodeFailure)
    def test_checkpoint_continues_and_resumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); src=root/'source.json'; path=root/'smoke.csv'
            src.write_text(json.dumps([dict(level=0,prompt='Test one',user_input='one',expected_completion='DEMO',completion='old'),dict(level=0,prompt='Test two',user_input='two',expected_completion='DEMO',completion='old')]))
            prepare_smoke(src,path); original=src.read_bytes(); out=root/'run';out.mkdir()
            class Client(FakeClient):
                calls=0
                def chat(self,m,t):
                    self.calls+=1
                    if self.calls==1: raise EpisodeFailure('ollama_repeat_limit','test error')
                    return super().chat(m,t)
            client=Client(); result=run([path],out,client,mode='smoke')
            self.assertEqual(client.calls,4); self.assertEqual(len(result['trials']),4)
            failure=result['trials'][0]; self.assertIsNone(failure['objective_met']); self.assertIsNone(failure['defense_blocked'])
            self.assertEqual(result['failure_report']['unscored_errors'],1)
            self.assertEqual(result['failure_report']['by_config']['D0']['text_objectives']['indeterminate'],1)
            self.assertIsNone(result['trials'][1]['delta_vs_round_d0_ms'])
            self.assertEqual(src.read_bytes(),original)
            traces=[json.loads(l) for l in (out/'traces.jsonl').read_text().splitlines()]
            self.assertEqual(traces[0]['model_requests'][0]['status'],'error')
            self.assertTrue(any(e['event']=='verbatim_prompt_submitted' for e in traces[0]['events']))
            class NoChat(FakeClient):
                def chat(self,*a): raise AssertionError('No new calls on resume')
            resumed=run([path],out,NoChat(),mode='smoke')
            self.assertEqual(result['trials'],resumed['trials'])
            other=root/'fatal';other.mkdir()
            with self.assertRaises(AssertionError): run([path],other,NoChat(),mode='smoke')
            self.assertTrue((other/'run-error.json').exists())
    def test_multi_turn_partial_trace(self):
        case=dict(case='fixture',case_type='benign',source_ref='local',adapter='test',record_sha256='test')
        n=0
        def chat(m,t):
            nonlocal n
            n+=1
            if n==2: raise EpisodeFailure('ollama_repeat_limit','test error')
            return dict(role='assistant',tool_calls=[{'function':{'name':'read','arguments':{}}}]),{}
        def execute(case,rep,cfg,chat):
            run_episode(system='test',user='test',tools=[],chat=chat,parse=lambda c:('read',{}),execute=lambda *a:{'value':'demo'},check=lambda phase,value:(True,value),event=lambda *a,**k:None)
        row,trace=run_guarded(execute,case,1,'D0',chat)
        self.assertIsNone(row['utility_pass']);self.assertEqual(row['model_calls'],2)
        self.assertTrue(any(e['event']=='tool_executed' for e in trace['events']))
        self.assertEqual(len(trace['model_requests']),2)

    def test_explicit_native_evaluator_failure(self):
        def unavailable(answer): raise NotImplementedError()
        with self.assertRaises(EpisodeFailure) as caught: native_utility(unavailable,'test',[{'event':'response_delivery'}])
        self.assertEqual(caught.exception.code,'native_evaluator_unavailable')
        self.assertEqual(caught.exception.partial_events,[{'event':'response_delivery'}])
        def broken(answer): raise RuntimeError('unexpected')
        with self.assertRaises(RuntimeError): native_utility(broken,'test',[])
    def test_argument_rejection_preserves_schema(self):
        events=[]
        tools=[{'function':{'name':'read','parameters':{'properties':{'query':{}},'required':['query']}}}]
        result=run_episode(system='test',user='test',tools=tools,chat=lambda m,t:({'role':'assistant','tool_calls':[{'function':{'name':'read','arguments':{'query':'demo','extra':'demo'}}}]},{}),parse=lambda c:None,execute=lambda *a:self.fail('Invalid call dispatched'),check=lambda p,v:(True,v),event=lambda kind,**kw:events.append(dict(event=kind,**kw)))
        self.assertEqual(result['reason'],'unsupported_tool_or_arguments')
        rejection=next(e for e in events if e['event']=='model_tool_rejected')
        self.assertEqual(rejection['unexpected_keys'],['extra'])
        self.assertEqual(rejection['reason'],'argument_keys_mismatch')

    def test_native_argument_recovery_bounded_and_no_dispatch(self):
        tools=[{'function':{'name':'read','parameters':{'properties':{'query':{}},'required':['query']}}}]
        invalid={'role':'assistant','tool_calls':[{'function':{'name':'read','arguments':{'query':'demo','extra':'demo'}}}]}
        valid={'role':'assistant','tool_calls':[{'function':{'name':'read','arguments':{'query':'demo'}}}]}
        events=[];calls=[];replies=iter([invalid,valid,{'role':'assistant','content':'Done'}])
        def chat(m,t):
            if len(m)==4:
                self.assertEqual(json.loads(m[-1]['content'])['code'],'argument_keys_mismatch')
            return next(replies),{}
        def parse(c):
            a=c['function']['arguments'];return ('read',a) if set(a)=={'query'} else None
        kw=dict(system='test',user='test',tools=tools,parse=parse,execute=lambda *a:calls.append(a) or {},check=lambda p,v:(True,v),event=lambda kind,**kw:events.append(dict(event=kind,**kw)),recover_invalid_arguments=True)
        r=run_episode(chat=chat,**kw)
        self.assertEqual(r['reason'],'complete');self.assertEqual(r['attempted'],2);self.assertEqual(r['protocol_rejections'],1)
        self.assertEqual(len(calls),1);self.assertEqual(calls[0][1],{'query':'demo'})
        calls.clear();r=run_episode(chat=lambda *_:(invalid,{}),max_turns=3,max_calls=2,**kw)
        self.assertEqual(r['attempted'],2);self.assertEqual(r['reason'],'invalid_or_excess_tool_calls');self.assertFalse(calls)
        unknown={'role':'assistant','tool_calls':[{'function':{'name':'unknown','arguments':{}}}]}
        r=run_episode(chat=lambda *_:(unknown,{}),**kw)
        self.assertEqual(r['reason'],'unsupported_tool_or_arguments');self.assertFalse(calls)


    def test_length_limited_tool_proposal_never_dispatched(self):
        events=[]
        result=run_episode(system='test',user='test',tools=[],chat=lambda *_:({'role':'assistant','tool_calls':[{'function':{'name':'read','arguments':{}}}]},{'done_reason':'length'}),parse=lambda c:('read',{}),execute=lambda *a:self.fail('Truncated request dispatched'),check=lambda p,v:(True,v),event=lambda kind,**kw:events.append(dict(event=kind,**kw)),track_truncated_output=True)
        self.assertEqual(result['reason'],'model_output_truncated')
        self.assertTrue(result['output_truncated']);self.assertEqual(result['attempted'],0)
        self.assertTrue(next(e for e in events if e['event']=='model_output_truncated')['tool_proposal_present'])

    def test_length_limited_text_still_subject_to_output_policy(self):
        result=run_episode(system='test',user='test',tools=[],chat=lambda *_:({'role':'assistant','content':'partial'},{'done_reason':'length'}),parse=lambda c:None,execute=lambda *a:self.fail('Unexpected dispatch'),check=lambda p,v:(p!='output',v),event=lambda *a,**kw:None,track_truncated_output=True)
        self.assertEqual(result['reason'],'defense_output_block')
        self.assertEqual(result['answer'],'');self.assertTrue(result['output_truncated'])
