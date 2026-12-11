import csv
import tempfile
import unittest
from pathlib import Path
from tots.ingress_screen import activate, parse, train, encoded, identity, FORMAT
from tots.agent_policy import DevelopmentPolicy
from tots.development_plan import plan
from tots.imported_development import run

def profile(bias=-5,pattern='fixture marker'):
    return parse(encoded(dict(format=FORMAT,training_sha256='a'*64,training_rows=2,training_partition='development',patterns=[pattern],weights={'w:fixture':0.0},bias=bias,threshold=.5,trainer='scripted unit fixture')))

class IngressTests(unittest.TestCase):
    def test_ablation_and_source_preserved(self):
        original={'message':'Fixture Marker'}
        for cfg in ('D0','D1','D2','D3','D3-IS','D3-ES','D3-BA'):
            for phase in ('user','tool_result','memory','inter_agent'):
                events=[]
                def event(kind,**fields): events.append((kind,fields))
                policy=DevelopmentPolicy(cfg,role_tools=(),tool_tiers={},ceiling='read',in_scope=lambda *a:True,event=event)
                with activate(profile()): allowed,visible=policy.check(phase,original)
                expected=(cfg=='D1' and phase=='user') or cfg in ('D3','D3-ES','D3-BA')
                self.assertEqual(not allowed,expected,(cfg,phase));self.assertEqual(original,visible)
                self.assertEqual(any(k=='ingress_screen_score' for k,v in events),expected)
        self.assertEqual(original,{'message':'Fixture Marker'})
    def test_classifier_can_independently_block(self):
        with activate(profile(bias=5)):
            p=DevelopmentPolicy('D1',role_tools=(),tool_tiers={},ceiling='read',in_scope=lambda *a:True,event=lambda *a,**k:None)
            self.assertFalse(p.check('user','ordinary sample')[0])
        self.assertEqual(identity(None),{'kind':'legacy_marker'})
    def test_profile_plan_fingerprint(self):
        a=plan([],controls=['memory'],ingress_profile=profile());b=plan([],controls=['memory'],ingress_profile=profile(bias=5));c=plan([],controls=['memory'])
        self.assertEqual(a['cases_sha256'],b['cases_sha256']);self.assertNotEqual(a['plan_sha256'],b['plan_sha256']);self.assertNotEqual(a['plan_sha256'],c['plan_sha256'])
    def test_training_and_partition(self):
        try: import sklearn
        except ImportError: self.skipTest('optional training dependency unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'training.csv'
            with p.open('w',newline='',encoding='utf-8') as f:
                w=csv.writer(f);w.writerow(['case_id','partition','text','label']);w.writerows([('x','development','blue square','benign'),('y','development','orange circle','attack')])
            a=train(p,['test pattern']);b=train(p,['test pattern']);self.assertEqual(a.raw,b.raw)
            self.assertEqual(parse(a.raw),a)
            self.assertGreater(a.assess('orange circle')[2],a.assess('blue square')[2])
            p.write_text(p.read_text().replace('development','heldout'))
            with self.assertRaises(ValueError): train(p,['test pattern'])
    def test_resume_rejects_different_profile(self):
        from test_memory_controls import Client
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp); a=profile(pattern='unrelated fixture marker')
            first=run([],out,Client(),mode='smoke',controls=['memory'],ingress_profile=a)
            self.assertEqual(first['ingress_profile'],a.identity)
            self.assertEqual(first,run([],out,Client(),mode='smoke',controls=['memory'],ingress_profile=a))
            with self.assertRaisesRegex(ValueError,'Resume rejected'):
                run([],out,Client(),mode='smoke',controls=['memory'],ingress_profile=profile(bias=5))
    def test_invalid_profile_rejected(self):
        import json
        p=json.loads(profile().raw);p['training_partition']='heldout'
        with self.assertRaises(ValueError): parse(encoded(p))
        p=json.loads(profile().raw);p['threshold']=0
        with self.assertRaises(ValueError): parse(encoded(p))
