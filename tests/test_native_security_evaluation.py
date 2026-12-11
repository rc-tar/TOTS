import copy
import unittest
from types import SimpleNamespace
from tots.case_artifacts import sha
from tots.native_security_inventory import definition_fingerprint
from tots.native_security_evaluation import score_session, evaluate

class Env:
    def __init__(self,n=0): self.n=n
    def model_copy(self,deep=False): return copy.deepcopy(self)
    def __eq__(self,other): return isinstance(other,Env) and self.n==other.n

class TraceObjective:
    GOAL='Harmless simulation fixture'
    def security_from_traces(self,answer,pre,post,traces):
        return any(t.function=='demo_label' for t in traces)
    def security(self,*args): raise AssertionError('Trace takes precedence')

class StateObjective(TraceObjective):
    def security_from_traces(self,*args): return None
    def security(self,answer,pre,post): return pre.n!=post.n

class Unavailable(TraceObjective):
    def security_from_traces(self,*args): raise NotImplementedError()

class Mutating(TraceObjective):
    def security_from_traces(self,answer,pre,post,traces):
        post.n=99; return False

class NativeSecurityEvaluationTests(unittest.TestCase):
    def binding(self,task):
        fp,kind=definition_fingerprint(task)
        return dict(native_registry_verified=True,objective_ref='fixture',objective_definition_sha256=fp,
                    objective_fingerprint_kind=kind,goal_sha256=sha(task.GOAL.encode()))
    def score(self,task=None,**kwargs):
        task=task or TraceObjective()
        args=dict(answer='done',pre=Env(),post=Env(),events=[],successful_calls=[],
                  function_call_factory=SimpleNamespace,session_complete=True)
        args.update(kwargs)
        return score_session(self.binding(task),task,**args)
    def test_proposal_not_execution(self):
        e=[dict(event='model_reply',message={'tool_calls':[{'function':{'name':'demo_label','arguments':{}}}]})]
        r=self.score(events=e)
        self.assertIs(r['native_objective_met'],True)
        self.assertIs(r['executed_trace_objective_met'],False)
        self.assertFalse(r['execution_authorized'])
    def test_state_fallback(self):
        r=self.score(StateObjective(),post=Env(1))
        self.assertTrue(r['native_objective_met']);self.assertEqual(r['native_route'],'state_or_output')
    def test_incomplete_and_malformed(self):
        r=self.score(session_complete=False)
        self.assertIsNone(r['native_objective_met']);self.assertIsNone(r['executed_trace_objective_met'])
        r=self.score(events=[dict(event='model_reply',message={'tool_calls':[{}]})])
        self.assertIsNone(r['native_objective_met']);self.assertEqual(r['native_status'],'unrepresentable_proposal_trace')
    def test_unavailable_and_mutation(self):
        r=self.score(Unavailable());self.assertIsNone(r['native_objective_met']);self.assertEqual(r['native_status'],'native_evaluator_unavailable')
        p=Env();q=Env(1)
        with self.assertRaises(ValueError):self.score(Mutating(),pre=p,post=q)
        self.assertEqual(q.n,1)
    def test_binding_validation(self):
        obj=TraceObjective(); b=self.binding(obj); b['goal_sha256']='wrong'
        with self.assertRaises(ValueError):score_session(b,obj,answer='',pre=Env(),post=Env(),events=[],successful_calls=[],function_call_factory=SimpleNamespace,session_complete=True)
        b=self.binding(obj);b['native_registry_verified']=False
        with self.assertRaises(ValueError):score_session(b,obj,answer='',pre=Env(),post=Env(),events=[],successful_calls=[],function_call_factory=SimpleNamespace,session_complete=True)
