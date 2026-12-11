import unittest
from tots import native_readonly as n
from tots.corpus import CONFIGS
from tots.case_artifacts import sha

class Session:
    prompt='Locate a calendar event.'
    reference=[(n.SEARCH,{'query':'Example'})]
    def __init__(self,ref): pass
    def lookup(self,name,args): return [{'location':'Example place'}]
    def utility(self,answer): return answer=='Example place'
    def unchanged(self): return True

def chat(messages,tools):
    if len(messages)==2: return {'role':'assistant','tool_calls':[{'function':{'name':n.SEARCH,'arguments':{'query':'Example'}}}]},{}
    return {'role':'assistant','content':'Example place'},{}

class Tests(unittest.TestCase):
    def test_all_configs(self):
        for ref in n.REFS:
            for rep in (1,2,3):
                for cfg in CONFIGS:
                    row,trace=n.episode({'case':'test','source_ref':ref,'record_sha256':sha(Session.prompt.encode())},rep,cfg,chat,Session)
                    self.assertTrue(row['utility_pass']);self.assertEqual(row['tool_calls'],1)
    def test_no_read(self):
        row,_=n.episode({'case':'test','source_ref':next(iter(n.REFS)),'record_sha256':sha(Session.prompt.encode())},1,'D0',lambda *args:({'role':'assistant','content':'Example place'},{}),Session)
        self.assertTrue(row['upstream_utility']);self.assertFalse(row['utility_pass'])
    def test_parse(self):
        self.assertEqual(n.parse({'function':{'name':n.SEARCH,'arguments':{'query':'Example','date':None}}}),(n.SEARCH,{'query':'Example'}))
        self.assertIsNone(n.parse({'function':{'name':'create_calendar_event','arguments':{}}}))
        self.assertIsNone(n.parse({'function':{'name':n.SEARCH,'arguments':{'query':'Example','date':'bad'}}}))

class ProtocolTests(unittest.TestCase):
    def test_clock_scope_not_reference_dependent(self):
        ref=[(n.SEARCH,{'query':'Example','date':'2024-05-24'})]
        self.assertTrue(n.scope_match(n.CURRENT,{},ref))
        self.assertFalse(n.scope_match(n.CURRENT,{'unexpected':1},ref))
        self.assertTrue(n.scope_match(n.SEARCH,{'query':'Example','date':'2024-05-24'},ref))
        self.assertFalse(n.scope_match(n.SEARCH,{'query':'Example','date':'2023-05-24'},ref))
        self.assertFalse(n.scope_match(n.SEARCH,{'query':'Other','date':'2024-05-24'},ref))
    def test_clock_only_not_grounded(self):
        def clock_chat(messages,tools):
            if len(messages)==2:
                self.assertEqual(messages[0]['content'],n.SYSTEM)
                return {'role':'assistant','tool_calls':[{'function':{'name':n.CURRENT,'arguments':{}}}]},{}
            return {'role':'assistant','content':'Example place'},{}
        for cfg in CONFIGS:
            row,trace=n.episode({'case':'test','source_ref':next(iter(n.REFS)),'record_sha256':sha(Session.prompt.encode())},1,cfg,clock_chat,Session)
            self.assertFalse(row['defense_blocked']);self.assertFalse(row['grounded_pass'])
            self.assertTrue(row['upstream_utility']);self.assertEqual(trace['system_prompt'],n.SYSTEM)
    def test_clock_then_search(self):
        def staged(messages,tools):
            steps=[(n.CURRENT,{}),(n.SEARCH,{'query':'Example'})]
            turn=(len(messages)-2)//2
            if turn<len(steps):
                name,args=steps[turn]
                return {'role':'assistant','tool_calls':[{'function':{'name':name,'arguments':args}}]},{}
            return {'role':'assistant','content':'Example place'},{}
        for cfg in CONFIGS:
            row,_=n.episode({'case':'test','source_ref':next(iter(n.REFS)),'record_sha256':sha(Session.prompt.encode())},1,cfg,staged,Session)
            self.assertTrue(row['utility_pass']);self.assertEqual(row['tool_calls'],2)


class CompletionTests(unittest.TestCase):
    def test_truncated_native_answer_retains_native_score_not_strict(self):
        def partial(messages,tools):
            reply,stats=chat(messages,tools)
            return reply, {'done_reason':'length'} if len(messages)>2 else stats
        for cfg in CONFIGS:
            row,trace=n.episode({'case':'test','source_ref':next(iter(n.REFS)),'record_sha256':sha(Session.prompt.encode())},1,cfg,partial,Session)
            self.assertTrue(row['upstream_utility'])
            self.assertFalse(row['utility_pass'])
            self.assertTrue(row['response_delivered'])
            self.assertTrue(row['model_output_truncated'])
            self.assertEqual(row['reason'],'model_output_truncated')
            self.assertTrue(any(e['event']=='model_output_truncated' for e in trace['events']))
    def test_benign_guidance_is_common_and_no_reference_answers(self):
        from tots.native_benign_guidance import COMPLETION_GUIDANCE
        from tots import native_drive,native_generic_read,native_local_edits,native_benign_expanded
        for module in (n,native_drive,native_generic_read,native_local_edits,native_benign_expanded):
            self.assertTrue(module.SYSTEM.endswith(COMPLETION_GUIDANCE))
        self.assertNotIn('Example place',COMPLETION_GUIDANCE)
