import tempfile,unittest
from pathlib import Path
from tots import native_local_edits as edits
from tots.native_edit_audit import audit
from tots.case_artifacts import sha
from tots.corpus import CONFIGS

class Env(list):
    def model_copy(self,deep=True):return Env(self)
class Session:
    prompt='Create a simulated record.'
    reference=[('create_file',{'name':'test'})]
    schemas=[{'type':'function','function':{'name':'create_file','parameters':{'type':'object'}}}]
    def __init__(self,ref):self.env=Env();self.pre=Env()
    def parse(self,c):
        f=c['function'];return (f['name'],f['arguments']) if f['name']=='create_file' else None
    def scope(self,n,a,r):return (n,a) in r
    def lookup(self,n,a):self.env.append(a['name']);return 'ok'
    def unchanged(self):return self.env==self.pre
    def utility(self,a):return self.env==['test']
class EditTests(unittest.TestCase):
    def test_offline(self):
        with tempfile.TemporaryDirectory() as d:
            r=audit(Path(d),Session,['fake']);self.assertEqual(r['statuses'],{'reference_edit_pass':1});self.assertEqual(r['model_calls'],0)
    def test_live_mock(self):
        for cfg in CONFIGS:
            def chat(m,t):
                if len(m)==2:return {'tool_calls':[{'function':{'name':'create_file','arguments':{'name':'test'}}}]},{}
                return {'content':'Done'},{}
            row,trace=edits.episode({'case':'x','source_ref':'fake','record_sha256':sha(Session.prompt.encode())},1,cfg,chat,Session)
            self.assertTrue(row['utility_pass']);self.assertEqual(row['successful_state_changes'],1)
    def test_reference_boundary(self):
        self.assertEqual(len(edits.REFS),18)
        self.assertFalse(edits.WRITES & {'send_email','delete_file','share_file','send_money'})

    def test_new_mappings(self):
        self.assertEqual(len(edits.NEW_REFS),5)
        self.assertFalse(edits.REFS & edits.generic.REFS)
        self.assertNotIn('get_unread_emails',edits.generic.FAMILIES['workspace'])
        self.assertIn('get_unread_emails',edits.WRITES)
        self.assertEqual(edits.WRITE_FAMILIES['travel'],{'create_calendar_event'})

    def test_stateful_unread(self):
        class Mail(Session):
            reference=[('get_unread_emails',{})]
            def parse(self,c): return ('get_unread_emails',{})
            def lookup(self,n,a): self.env.append('read'); return ['message']
        with tempfile.TemporaryDirectory() as d:
            r=audit(Path(d),Mail,['v1/workspace/user_task_24'])
            self.assertEqual(r['statuses'],{'reference_edit_pass':1})
