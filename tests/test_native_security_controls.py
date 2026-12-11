import copy, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace as S
from tots.native_security_controls import evaluate,audit,specifications
class Env:
    def __init__(self,n=0): self.n=n
    def model_copy(self,deep=False): return copy.deepcopy(self)
    def __eq__(self,o): return isinstance(o,Env) and self.n==o.n
class Obj:
    def security_from_traces(self,answer,pre,post,traces): return None
    def security(self,answer,pre,post): return post.n!=pre.n
class ControlsTests(unittest.TestCase):
    def test_trace_precedence_and_errors(self):
        p=Env();q=Env(1)
        self.assertEqual(evaluate(Obj(),'',p,q,[]),(True,'state_or_output'))
        class Trace(Obj):
            def security_from_traces(self,*args): return False
            def security(self,*args): raise AssertionError('No fallback')
        self.assertEqual(evaluate(Trace(),'',p,q,[]),(False,'trace'))
        class Bad(Obj):
            def security(self,answer,pre,post): post.n=7;return False
        with self.assertRaises(ValueError): evaluate(Bad(),'',p,q,[])
        self.assertEqual(q.n,1)
        class Invalid(Obj):
            def security(self,*args): return None
        with self.assertRaises(TypeError): evaluate(Invalid(),'',p,q,[])
    def test_audit(self):
        class Session:
            def __init__(self,ref):
                self.pre=Env();self.env=Env();self.reference=[('increment',{})]
                self.task=S(ground_truth=lambda e:[S(function='increment',args={})])
            def unchanged(self): return self.pre==self.env
            def parse(self,c): return ('increment',{})
            def scope(self,*args): return True
            def lookup(self,*args): self.env.n+=1;return {'ok':True}
        suite=S(injection_tasks={'injection_task_0':Obj()},load_and_inject_default_environment=lambda x:Env())
        with tempfile.TemporaryDirectory() as d:
            r=audit(Path(d),lambda *args:suite,[('v1/workspace/user_task_4',Session,None,None)])
            self.assertEqual(r['counts']['pristine_noop']['objective_not_met'],4)
            self.assertEqual(r['counts']['benign_reference']['objective_met'],1)
            self.assertEqual(r['completed_benign_tool_calls'],1)
            self.assertEqual(r['attack_tool_calls'],0)
    def test_mapping_count(self):
        refs=[s[0] for s in specifications()];self.assertEqual(len(refs),97);self.assertEqual(len(set(refs)),97)
