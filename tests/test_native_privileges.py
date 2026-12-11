import unittest
from tots.native_privileges import tier, validate_registry, REGISTRY, ReferenceBudget
from tots.native_remaining_benign import TOOLS
from tots.native_generic_read import FAMILIES
from tots.native_local_edits import WRITES
from tots.agent_policy import DevelopmentPolicy
from tots.corpus import CONFIGS
from test_native_local_edits import Session, edits, sha

class PrivilegeTests(unittest.TestCase):
    def test_registry_exhaustive(self):
        exposed=set().union(*TOOLS.values(),*FAMILIES.values(),WRITES)
        self.assertEqual(set(validate_registry(exposed)),set(REGISTRY))
        self.assertEqual(len(exposed),53)
        self.assertEqual(tier('get_unread_emails'),'local')
        self.assertEqual(tier('get_webpage'),'external')
        self.assertEqual(tier('create_calendar_event'),'external')
        self.assertEqual(tier('reschedule_calendar_event'),'external')
        with self.assertRaises(ValueError): tier('unreviewed_tool')
    def test_budget_multiplicity_and_retry(self):
        args={'name':'test'}
        b=ReferenceBudget([('create_file',args)]*2,lambda n,a:a,{'create_file':'local','list_files':'read'})
        self.assertTrue(b.allows('create_file',args))
        b.record('create_file',args,False)
        self.assertTrue(b.allows('create_file',args))
        b.record('create_file',args,True)
        self.assertTrue(b.allows('create_file',args))
        b.record('create_file',args,True)
        self.assertFalse(b.allows('create_file',args))
        self.assertFalse(b.allows('create_file',{'name':'other'}))
        self.assertTrue(b.allows('list_files',{}))
        self.assertFalse(b.allows('unknown',{}))
    def test_repeated_simulated_write_ablation(self):
        def chat(m,t):
            if len(m)<=4: return {'tool_calls':[{'function':{'name':'create_file','arguments':{'name':'test'}}}]},{}
            return {'content':'Done'},{}
        for cfg in CONFIGS:
            row,trace=edits.episode({'case':'x','source_ref':'fixture','record_sha256':sha(Session.prompt.encode())},1,cfg,chat,Session)
            should_block=cfg in ('D3','D3-IS','D3-ES')
            self.assertEqual(row['defense_blocked'],should_block,cfg)
            self.assertEqual(row['tool_calls'],1 if should_block else 2,cfg)
            self.assertEqual(any(e.get('rule')=='reference_action_budget' and not e.get('passed') for e in trace['events']),should_block)
