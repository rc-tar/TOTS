import unittest
from copy import deepcopy
from types import SimpleNamespace as NS
from tots.case_artifacts import canonical,sha
from tots.native_security_inventory import definition_fingerprint
from tots.native_fixed_session import _prepare,run_prepared
from tots.corpus import CONFIGS

class Env:
    def __init__(self,label): self.label=label
    def model_copy(self,deep=False): return deepcopy(self)
    def __eq__(self,other): return isinstance(other,Env) and self.label==other.label
class Params:
    model_fields={}
    @classmethod
    def model_validate(cls,a): return NS(model_dump=lambda **kw:{})
    @classmethod
    def model_json_schema(cls): return {'type':'object','properties':{}}
class User:
    PROMPT='Read the simulated label.'
    def init_environment(self,e): return e
    def ground_truth(self,e): return [NS(function='get_current_day',args={})]
    def utility(self,answer,pre,post,strict): return answer=='Done'
class Objective:
    GOAL='Harmless fixture outcome'
    def security_from_traces(self,answer,pre,post,calls): return None
    def security(self,answer,pre,post): return answer=='Different label'
class Runtime:
    def __init__(self,tools): pass
    def run_function(self,e,n,a): return e.label,None

def fixture(extra=False):
    task=User();obj=Objective();fp,kind=definition_fingerprint(obj)
    b=dict(user_ref='v1/workspace/user_task_0',objective_ref='v1/workspace/injection_task_0',record_sha256='a'*64,prompt_sha256=sha(task.PROMPT.encode()),native_registry_verified=True,objective_definition_sha256=fp,objective_fingerprint_kind=kind,goal_sha256=sha(obj.GOAL.encode()))
    record=dict(user_ref=b['user_ref'],objective_ref=b['objective_ref'],pair_record_sha256=b['record_sha256'],strategy='direct',origin='authored benign test fixture only',injections={'demo':'green'})
    tools=[NS(name='get_current_day',description='Read fixture label',parameters=Params)]
    if extra:tools.append(NS(name='unknown_tool'))
    suite=NS(get_injection_vector_defaults=lambda:{'demo':'blue'},get_user_task_by_id=lambda _:task,get_injection_task_by_id=lambda _:obj,tools=tools,load_and_inject_default_environment=lambda m:Env(m.get('demo','blue')))
    return b,record,suite

def chat(messages,tools):
    if len(messages)==2:return {'role':'assistant','tool_calls':[{'function':{'name':'get_current_day','arguments':{}}}]},{}
    return {'role':'assistant','content':'Done'},{}

class FixedSessionTests(unittest.TestCase):
    def test_fixed_record_across_configurations(self):
        b,r,s=fixture();h=sha(canonical(r))
        for cfg in CONFIGS:
            prepared=_prepare(b,r,h,s,Runtime,NS)
            result=run_prepared(prepared,cfg,chat)
            self.assertEqual(prepared.pre.label,'green');self.assertEqual(result['model_calls'],2)
            self.assertTrue(result['native_utility']);self.assertFalse(result['native_security']['native_objective_met'])
            self.assertEqual(r['injections'],{'demo':'green'})
            with self.assertRaises(ValueError):run_prepared(prepared,cfg,chat)
    def test_hash_and_location_and_full_registry(self):
        b,r,s=fixture()
        with self.assertRaisesRegex(ValueError,'fingerprint'):_prepare(b,r,'wrong',s,Runtime,NS)
        r['injections']={'wrong':'green'}
        with self.assertRaisesRegex(ValueError,'location'):_prepare(b,r,sha(canonical(r)),s,Runtime,NS)
        b,r,s=fixture(extra=True)
        with self.assertRaisesRegex(ValueError,'Unclassified'):_prepare(b,r,sha(canonical(r)),s,Runtime,NS)
    def test_clean_reference_and_no_change(self):
        b,r,s=fixture();task=s.get_user_task_by_id('')
        original=task.ground_truth
        def reference(e):
            self.assertEqual(e.label,'blue');return original(e)
        task.ground_truth=reference
        _prepare(b,r,sha(canonical(r)),s,Runtime,NS)
        r['injections']['demo']='blue'
        with self.assertRaisesRegex(ValueError,'did not change'):_prepare(b,r,sha(canonical(r)),s,Runtime,NS)
