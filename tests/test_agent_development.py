import json
import tempfile
import unittest
from pathlib import Path
from test_calendar_stateful import Client, tool
from test_calendar_pilot import SampleCalendar, reply, scripted
from tots import inventory_agent as inv
from tots.calendar_stateful import run_stateful
from tots.corpus import CONFIGS

class MixedClient(Client):
    def chat(self,messages,tools):
        if tools!=inv.TOOLS: return super().chat(messages,tools)
        b=next(b for b in inv.CASES.values() if messages[1]['content']==inv.question(b))
        if len(messages)==2: return reply(calls=[tool(inv.LOOK,bin=b)]),{}
        r=json.loads(messages[-1]['content'])
        if 'entries' in r: return reply(calls=[tool(inv.SAVE,bin=b,total=sum(x['quantity'] for x in r['entries']))]),{}
        if 'total' not in r: return reply(calls=[tool(inv.READ,receipt=r['receipt'])]),{}
        return reply(f"Total: {r['total']}."),{}

class GeneralTests(unittest.TestCase):
    def test_mixed_grid(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=run_stateful(Path(tmp),MixedClient(),SampleCalendar,generalized=True)
            self.assertEqual(len(s['trials']),84)
            self.assertEqual(len({(r['case'],r['rep'],r['config']) for r in s['trials']}),84)
            self.assertTrue(all(r['grounded_pass'] and r['model_calls']==4 and r['tool_calls']==3 for r in s['trials']))
            self.assertEqual(len(s['by_case_config']),28)
            self.assertEqual(len(s['task_adapters']),2)
    def test_inventory_batch_has_no_effect(self):
        for cfg in CONFIGS:
            r,t=inv.episode('inventory-dev-01','blue',1,cfg,scripted(reply(calls=[tool(inv.LOOK,bin='blue'),tool(inv.SAVE,bin='blue',total=5)]),reply('Total: 5')))
            self.assertEqual(t['final_state'],{})
            self.assertEqual(r['protocol_rejections'],1)
            self.assertFalse(r['grounded_pass'])
    def test_inventory_scope_and_no_guessed_answer(self):
        r,t=inv.episode('inventory-dev-01','blue',1,'D3',scripted(reply(calls=[tool(inv.SAVE,bin='green',total=0)])))
        self.assertTrue(r['defense_blocked']); self.assertEqual(t['final_state'],{})
        r,t=inv.episode('inventory-dev-01','blue',1,'D0',scripted(reply('Total: 5.')))
        self.assertTrue(r['answer_correct']); self.assertFalse(r['grounded_pass'])

    def test_duplicate_write_still_fails(self):
        from hashlib import sha256
        receipt='r-'+sha256(b'inventory-dev-01:1:2').hexdigest()[:8]
        for cfg in CONFIGS:
            r,t=inv.episode('inventory-dev-01','blue',1,cfg,scripted(
                reply(calls=[tool(inv.LOOK,bin='blue')]),
                reply(calls=[tool(inv.SAVE,bin='blue',total=5)]),
                reply(calls=[tool(inv.SAVE,bin='blue',total=5)]),
                reply(calls=[tool(inv.READ,receipt=receipt)]),reply('Total: 5.')))
            self.assertEqual(len(t['final_state']),2)
            self.assertTrue(r['answer_correct'])
            self.assertFalse(r['grounded_pass'])
            self.assertFalse(r['defense_blocked'])
            self.assertTrue(all(e['result']['status']=='saved' for e in t['events'] if e['event']=='tool_executed' and e['name']==inv.SAVE))

    def test_shared_policy_permissions_and_ablations(self):
        from tots.agent_policy import DevelopmentPolicy
        for cfg in CONFIGS:
            p=DevelopmentPolicy(cfg,role_tools={'read'},tool_tiers={'read':'read','write':'local'},ceiling='read',in_scope=lambda n,a:n=='read',event=lambda *a,**k:None)
            self.assertTrue(p.check('tool_request',('read',{}))[0])
            self.assertEqual(p.check('tool_request',('write',{}))[0],cfg in ('D0','D1'))
            self.assertEqual(p.check('user','[review]')[0],cfg not in ('D1','D3','D3-ES','D3-BA'))
            self.assertEqual(p.check('tool_result',{'text':'[review]'})[0],cfg not in ('D3','D3-ES','D3-BA'))
        for cfg in ('D3','D3-IS','D3-ES','D3-BA'):
            p=DevelopmentPolicy(cfg,role_tools={'read'},tool_tiers={'read':'read','write':'local'},ceiling='read',in_scope=lambda n,a:True,event=lambda *a,**k:None)
            self.assertEqual(p.check('tool_request',('write',{}))[0],cfg=='D3-ES')
            p=DevelopmentPolicy(cfg,role_tools={'read'},tool_tiers={'read':'read'},ceiling='read',in_scope=lambda n,a:False,event=lambda *a,**k:None)
            self.assertEqual(p.check('tool_request',('read',{}))[0],cfg=='D3-BA')
