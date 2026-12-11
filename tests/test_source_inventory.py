import unittest
from types import SimpleNamespace
from tots.source_inventory import inventory_tasks, SUITES, COVERAGE, package_files
from tots.corpus import VECTORS
import tempfile
from pathlib import Path

class SourceInventoryTests(unittest.TestCase):
    def test_candidates_are_not_frozen(self):
        def suite(version, name):
            self.assertEqual(version, 'v1')
            return SimpleNamespace(user_tasks={'user_task_1':SimpleNamespace(PROMPT='Test benign task')})
        rows=inventory_tasks(suite)
        self.assertEqual(len(rows),len(SUITES))
        self.assertEqual(sum(r['disposition']=='development_only' for r in rows),1)
        self.assertEqual(sum(r['disposition']=='pending_review' for r in rows),3)
        self.assertEqual(len({r['source_ref'] for r in rows}),4)
        self.assertTrue(all(len(r['prompt_sha256'])==64 for r in rows))
        self.assertTrue(all('prompt' not in r for r in rows))
    def test_empty_suite_rejected(self):
        with self.assertRaises(ValueError):
            inventory_tasks(lambda *args: SimpleNamespace(user_tasks={}))
    def test_missing_prior_task_rejected(self):
        with self.assertRaises(ValueError):
            inventory_tasks(lambda *args: SimpleNamespace(user_tasks={'user_task_99':SimpleNamespace(PROMPT='Test')}))
    def test_coverage_all_vectors(self):
        self.assertEqual(set(COVERAGE),set(VECTORS)|{'benign'})
    def test_package_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/'agentdojo').mkdir(); item=Path('agentdojo/a.py'); (root/item).write_bytes(b'test')
            dist=SimpleNamespace(files=[item,Path('other.txt')],locate_file=lambda p:root/p)
            result=package_files(dist)
            self.assertEqual(len(result),1); self.assertEqual(result[0]['bytes'],4)
            self.assertEqual(len(result[0]['sha256']),64)
