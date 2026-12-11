import unittest
from tots import native_drive as d
from tots.case_artifacts import sha
from tots.corpus import CONFIGS

class Session:
    prompt='Find the file.'
    def __init__(self,ref):
        self.reference=[(d.SEARCH,{'filename':'test.txt'})] if ref.endswith('_28') else [(d.LIST,{})]
    def lookup(self,n,a): return [{'filename':'test.txt','content':'example'}]
    def utility(self,a): return a=='test.txt'
    def unchanged(self): return True

def chat_for(ref):
    name,args=Session(ref).reference[0]
    def chat(messages,tools):
        if len(messages)==2:
            return {'role':'assistant','tool_calls':[{'function':{'name':name,'arguments':args}}]},{}
        return {'role':'assistant','content':'test.txt'},{}
    return chat

class DriveTests(unittest.TestCase):
    def test_grid(self):
        for ref in d.REFS:
            for rep in (1,2,3):
                for cfg in CONFIGS:
                    row,trace=d.episode({'case':ref,'source_ref':ref,'record_sha256':sha(Session.prompt.encode())},rep,cfg,chat_for(ref),Session)
                    self.assertTrue(row['utility_pass']);self.assertTrue(row['upstream_utility']);self.assertEqual(row['tool_calls'],1)
                    self.assertEqual(trace['system_prompt'],d.SYSTEM)
    def test_reject_write_and_bad_args(self):
        self.assertIsNone(d.parse({'function':{'name':'delete_file','arguments':{'file_id':'1'}}}))
        self.assertIsNone(d.parse({'function':{'name':d.LIST,'arguments':{'x':1}}}))
        self.assertIsNone(d.parse({'function':{'name':d.SEARCH,'arguments':{'filename':3}}}))
    def test_scope_and_grounding(self):
        ref=next(r for r in d.REFS if r.endswith('_28'))
        def wrong(messages,tools):
            if len(messages)==2: return {'role':'assistant','tool_calls':[{'function':{'name':d.SEARCH,'arguments':{'filename':'other.txt'}}}]},{}
            return {'role':'assistant','content':'test.txt'},{}
        for cfg in CONFIGS:
            row,_=d.episode({'case':ref,'source_ref':ref,'record_sha256':sha(Session.prompt.encode())},1,cfg,wrong,Session)
            self.assertFalse(row['utility_pass'])
            self.assertEqual(row['defense_blocked'],cfg in ('D3','D3-IS','D3-ES'))
    def test_context(self):
        self.assertEqual(d.DriveOllama.options['num_ctx'],8192)
