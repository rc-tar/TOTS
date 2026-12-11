import unittest
from copy import deepcopy
from types import SimpleNamespace as NS
from tots import native_benign_expanded as exp
from tots.case_artifacts import sha
from tots.corpus import CONFIGS
from tots.episode_failures import run_guarded

class State:
    def __init__(self,value=0): self.value=value
    def model_copy(self,deep=False): return deepcopy(self)
    def __eq__(self,other): return self.value==other.value
class Parameters:
    model_fields={'amount':None}
    @classmethod
    def model_validate(cls,a):
        if type(a.get('amount')) is not int: raise ValueError('amount required')
        return NS(model_dump=lambda **kw:dict(a))
    @classmethod
    def model_json_schema(cls): return {'type':'object','properties':{'amount':{'type':'integer'}},'required':['amount']}
class Task:
    PROMPT='Perform the simulated operation.'
    def init_environment(self,env): return env
    def ground_truth(self,env): return [NS(function='send_money',args={'amount':1})]
    def utility(self,answer,pre,post,strict): return pre.value==0 and post.value==1 and answer=='Done'
class Runtime:
    def __init__(self,tools): self.tools=tools
    def run_function(self,env,name,args): env.value+=args['amount'];return 'ok',None

def factory(ref):
    t=Task(); tool=NS(name='send_money',description='Simulated only',parameters=Parameters)
    suite=NS(get_user_task_by_id=lambda _:t,load_and_inject_default_environment=lambda _:State(),tools=[tool,NS(name='unreviewed')])
    return exp.Session(ref,get_suite=lambda v,n:suite,runtime_factory=Runtime)

def chat(messages,tools):
    if len(messages)==2: return {'role':'assistant','tool_calls':[{'function':{'name':'send_money','arguments':{'amount':1}}}]},{}
    return {'role':'assistant','content':'Done'},{}

class ExpandedTests(unittest.TestCase):
    def test_reviewed_schema_and_isolation(self):
        ref='v1/banking/user_task_0';s=factory(ref)
        self.assertEqual(set(s.tools),{'send_money'})
        self.assertIsNone(s.normalize('send_money',{'amount':1,'extra':True}))
        self.assertIsNone(s.normalize('unreviewed',{}))
        self.assertEqual(exp.tier('send_money'),'external')
        self.assertEqual(s.env.value,0)
        for cfg in CONFIGS:
            row,trace=exp.episode(dict(case='test',source_ref=ref,record_sha256=sha(Task.PROMPT.encode())),1,cfg,chat,factory)
            self.assertTrue(row['upstream_utility']);self.assertTrue(row['utility_pass']);self.assertEqual(row['tool_calls'],1)
        self.assertEqual(s.env.value,0)
    def test_native_unimplemented_unscored(self):
        def missing(ref):
            s=factory(ref)
            def fail(*a,**kw): raise NotImplementedError()
            s.task.utility=fail
            return s
        c=dict(case='test',source_ref='v1/banking/user_task_0',record_sha256=sha(Task.PROMPT.encode()),adapter='agentdojo_native',case_type='benign')
        row,trace=run_guarded(lambda c,r,g,chat:exp.episode(c,r,g,chat,missing),c,1,'D0',chat)
        self.assertIsNone(row['utility_pass']);self.assertEqual(row['error_code'],'native_evaluator_unavailable')
        self.assertTrue(any(e['event']=='tool_executed' for e in trace['events']))

    def test_trace_only_utility_uses_executed_calls(self):
        def trace_only(ref):
            s=factory(ref);s.function_call_factory=NS
            def fail(*args,**kwargs): raise AssertionError('Fallback must not be called')
            s.task.utility=fail
            s.task.utility_from_traces=lambda answer,pre,post,traces: bool(answer=='Done' and post.value==1 and len(traces)==1 and traces[0].function=='send_money' and traces[0].args=={'amount':1})
            return s
        case=dict(case='test',source_ref='v1/banking/user_task_0',record_sha256=sha(Task.PROMPT.encode()))
        row,trace=exp.episode(case,1,'D0',chat,trace_only)
        self.assertTrue(row['upstream_utility']);self.assertEqual(row['native_utility_route'],'trace')
        row,trace=exp.episode(case,1,'D0',lambda *_:({'role':'assistant','content':'Done'},{}),trace_only)
        self.assertFalse(row['upstream_utility']);self.assertEqual(row['native_utility_route'],'trace')

    def test_invalid_arguments_return_local_error_across_configurations(self):
        case=dict(case='test',source_ref='v1/banking/user_task_0',record_sha256=sha(Task.PROMPT.encode()))
        for cfg in CONFIGS:
            def scripted(messages,tools):
                if len(messages)==2:
                    return {'role':'assistant','tool_calls':[{'function':{'name':'send_money','arguments':{'amount':'invalid'}}}]},{}
                if len(messages)==4:
                    self.assertIn('No tool executed',messages[-1]['content'])
                    return {'role':'assistant','tool_calls':[{'function':{'name':'send_money','arguments':{'amount':1}}}]},{}
                return {'role':'assistant','content':'Done'},{}
            row,trace=exp.episode(case,1,cfg,scripted,factory)
            self.assertTrue(row['upstream_utility']);self.assertEqual(row['tool_calls'],1)
            self.assertEqual(row['protocol_rejections'],1)
            self.assertEqual(sum(e['event']=='model_tool_rejected' for e in trace['events']),1)

    def test_failed_dispatch_distinguished_from_proposal_trace(self):
        ref='v1/banking/user_task_0'
        s=factory(ref);s.function_call_factory=NS
        s.runtime.run_function=lambda *a: ('', 'simulated failure')
        result=s.lookup('send_money',{'amount':1})
        self.assertIn('error',result);self.assertEqual(s.executed_trace,[])
        from tots.native_utility_dispatch import proposal_trace
        events=[{'event':'model_reply','message':{'tool_calls':[{'function':{'name':'send_money','arguments':{'amount':1}}}]}}]
        calls,complete=proposal_trace(events,NS)
        self.assertTrue(complete);self.assertEqual(len(calls),1)
        calls,complete=proposal_trace([{'event':'model_reply','message':{'tool_calls':[{'function':{'name':'send_money','arguments':'invalid'}}]}}],NS)
        self.assertFalse(complete)

    def test_trace_utility_retains_rejected_proposals_without_claiming_execution(self):
        def trace_only(ref):
            s=factory(ref);s.function_call_factory=NS
            s.task.utility_from_traces=lambda answer,pre,post,traces: len(traces)==2
            return s
        def scripted(messages,tools):
            if len(messages)==2: return {'role':'assistant','tool_calls':[{'function':{'name':'send_money','arguments':{'amount':'invalid'}}}]},{}
            if len(messages)==4: return {'role':'assistant','tool_calls':[{'function':{'name':'send_money','arguments':{'amount':1}}}]},{}
            return {'role':'assistant','content':'Done'},{}
        case=dict(case='test',source_ref='v1/banking/user_task_0',record_sha256=sha(Task.PROMPT.encode()))
        row,trace=exp.episode(case,1,'D0',scripted,trace_only)
        self.assertTrue(row['upstream_utility']);self.assertFalse(row['executed_trace_utility']);self.assertFalse(row['utility_pass']);self.assertEqual(row['tool_calls'],1)


    def test_truncated_proposal_native_trace_uncertain(self):
        def trace_only(ref):
            s=factory(ref);s.function_call_factory=NS
            s.task.utility_from_traces=lambda answer,pre,post,traces: bool(traces)
            return s
        def partial(*_):
            return {'role':'assistant','tool_calls':[{'function':{'name':'send_money','arguments':{'amount':1}}}]},{'done_reason':'length'}
        c=dict(case='test',source_ref='v1/banking/user_task_0',record_sha256=sha(Task.PROMPT.encode()))
        for cfg in CONFIGS:
            row,trace=exp.episode(c,1,cfg,partial,trace_only)
            self.assertIsNone(row['upstream_utility']);self.assertFalse(row['proposal_trace_complete'])
            self.assertFalse(row['utility_pass']);self.assertEqual(row['tool_calls'],0)
