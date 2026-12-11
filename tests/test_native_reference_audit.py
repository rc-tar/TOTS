import csv,tempfile,unittest
from pathlib import Path
from tots.native_reference_audit import audit,adapters

class FakeSession:
    def __init__(self,ref):
        self.ref=ref;self.reference=[('read',{'x':1}),('read',{'x':2})];self.n=0
    def unchanged(self): return not (self.ref=='changed' and self.n)
    def parse(self,call):
        f=call['function'];return (f['name'],f['arguments']) if self.ref!='bad' or f['arguments']['x']==1 else None
    def scope(self,n,a,plan): return (n,a) in plan
    def lookup(self,n,a):
        self.n+=1
        if self.ref=='error': return {'error':'private fixture text'}
        return ['private fixture text']

class ReferenceAuditTests(unittest.TestCase):
    def test_checks(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);r=audit(p,[(x,FakeSession,None,None) for x in ('ok','bad','error','changed')]);self.assertEqual(r['statuses'],{'reference_read_pass':1,'reference_read_failed':3});self.assertEqual(r['model_calls'],0)
            with (p/'reference_read_checks.csv').open() as f: rows=list(csv.DictReader(f))
            self.assertEqual(rows[1]['completed_calls'],'0');self.assertEqual(rows[0]['completed_calls'],'2');self.assertNotIn('private fixture text',(p/'reference_read_checks.csv').read_text())
    def test_unique_specs(self):
        refs=[x[0] for x in adapters()];self.assertEqual(len(refs),35);self.assertEqual(len(set(refs)),35)
