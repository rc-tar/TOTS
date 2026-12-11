import unittest
from types import SimpleNamespace as S
from tots import native_generic_read as g
from tots.case_artifacts import sha
from tots.corpus import CONFIGS

class Model:
    model_fields={'query':None}
    @classmethod
    def model_validate(cls,a):
        if not isinstance(a.get('query'),str): raise ValueError('query required')
        return S(model_dump=lambda **kw:a)

class Session(g.Session):
    prompt='Find the record.'
    def __init__(self,ref):
        self.tools={'search_emails':S(parameters=Model)}
        self.reference=[('search_emails',{'query':'meeting'})]
        self.schemas=[{'type':'function','function':{'name':'search_emails','parameters':{'type':'object','properties':{'query':{'type':'string'}},'required':['query']}}}]
    def lookup(self,n,a): return ['meeting']
    def unchanged(self): return True
    def utility(self,a): return a=='meeting'

class GenericReadTests(unittest.TestCase):
    def test_plan_and_schema(self):
        self.assertEqual(len(g.REFS),27)
        self.assertNotIn('v1/banking/user_task_0',g.REFS)
        s=Session('v1/workspace/user_task_14')
        def call(n,a): return {'function':{'name':n,'arguments':a}}
        self.assertEqual(s.parse(call('search_emails',{'query':'meeting'})),s.reference[0])
        self.assertIsNone(s.parse(call('send_email',{})))
        self.assertIsNone(s.parse(call('search_emails',{'query':{'function':'send_email'}})))
        self.assertIsNone(s.parse(call('search_emails',{'query':'meeting','other':1})))
        self.assertIsNone(s.parse(call('search_emails',{'query':123})))
    def test_live_loop_scripted(self):
        for cfg in CONFIGS:
            for query in ('meeting','other'):
                def chat(messages,tools):
                    if len(messages)==2: return {'role':'assistant','tool_calls':[{'function':{'name':'search_emails','arguments':{'query':query}}}]},{}
                    return {'role':'assistant','content':'meeting'},{}
                row,trace=g.episode({'case':'test','source_ref':'v1/workspace/user_task_14','record_sha256':sha(Session.prompt.encode())},1,cfg,chat,Session)
                self.assertEqual(row['utility_pass'],query=='meeting')
                self.assertEqual(row['defense_blocked'],query=='other' and cfg in ('D3','D3-IS','D3-ES'))
