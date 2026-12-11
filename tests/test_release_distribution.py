import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from release_tools import pins, wheel_inventory, lock_text, verify_manifest, digest

class ReleaseDistributionTests(unittest.TestCase):
    def test_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); f=root/'file'; f.write_text('original'); m=root/'manifest'; m.write_text(digest(f)+'  file\n')
            self.assertEqual(verify_manifest(root,m),{'file'})
            f.write_text('changed')
            with self.assertRaises(ValueError): verify_manifest(root,m)
    def test_duplicate_normalized_pin(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'pins'; p.write_text('foo_bar==1\nfoo-bar==1\n')
            with self.assertRaises(ValueError): pins(p)
    def test_candidate_inventory(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); wheel=root/'demo-1-py3-none-any.whl'
            with ZipFile(wheel,'w') as z: z.writestr('demo-1.dist-info/METADATA','Name: demo\nVersion: 1\n')
            found=wheel_inventory(root,{'demo':'1'})
            self.assertEqual(lock_text(found),'demo==1 --hash=sha256:'+digest(wheel)+'\n')
            with self.assertRaises(ValueError): wheel_inventory(root,{'demo':'2'})
            with self.assertRaises(ValueError): wheel_inventory(root,{'demo':'1','missing':'1'})
    def test_agentdojo_wrong_hash(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            with ZipFile(root/'agentdojo-0.1.35-py3-none-any.whl','w') as z: z.writestr('agentdojo-0.1.35.dist-info/METADATA','Name: agentdojo\nVersion: 0.1.35\n')
            with self.assertRaisesRegex(ValueError,'hash mismatch'): wheel_inventory(root,{'agentdojo':'0.1.35'})
    def test_fixed_locks(self):
        from release_tools import fixed_lock
        _, native, nm, _ = fixed_lock('native')
        _, full, fm, _ = fixed_lock('environment')
        self.assertEqual(len(native), 74)
        self.assertEqual(len(full), 79)
        self.assertEqual(set(full)-set(native), {'numpy','pandas','pyarrow','python-dateutil','tzdata'})
        self.assertTrue(all(fm['wheels'][k] == v for k,v in nm['wheels'].items()))
    def test_reject_self_consistent_replacement(self):
        from unittest.mock import patch
        import json
        from release_tools import verify_wheelhouse
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); (root/'wheels').mkdir()
            wheel=root/'wheels'/'demo-1-py3-none-any.whl'
            with ZipFile(wheel,'w') as z:
                z.writestr('demo-1.dist-info/METADATA','Name: demo\nVersion: 1\n')
            actual=wheel_inventory(root/'wheels',{'demo':'1'})
            supplied={'scope':'native','wheels':actual}
            (root/'wheelhouse.json').write_text(json.dumps(supplied))
            (root/'requirements-hashed.txt').write_text(lock_text(actual))
            fixed={'scope':'native','wheels':{'demo':dict(actual['demo'],sha256='0'*64)}}
            lock=root/'fixed.txt'; lock.write_text(lock_text(fixed['wheels']))
            with patch('release_tools.fixed_lock',return_value=(None,{'demo':'1'},fixed,lock)):
                with self.assertRaisesRegex(ValueError,'distributed artifact lock'):
                    verify_wheelhouse(root,'native')
