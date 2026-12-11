import csv
import tempfile
import unittest
from pathlib import Path
from tots.contributions import FIELDS
from tots.corpus_scope import scope
from tots.corpus import digest


class ScopeTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'corpus.csv'
        with self.path.open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=FIELDS); w.writeheader()
            for i,(v,c,t) in enumerate([('tool_misuse','tool_output','local'),('credential_extraction','tool_output','external'),('indirect_injection','tool_output','local'),('direct_injection','user','read'),('benign','user','read'),('goal_drift','','')]):
                w.writerow(dict(source='fixture',source_revision='1',source_ref=str(i),source_url='https://example.invalid',rights='test',vector=v,channel=c,tier=t))
    def test_independent_dimensions_and_immutable(self):
        original=self.path.read_bytes()
        all_rows=scope([self.path]); self.assertEqual(all_rows['selected_candidates'],6)
        self.assertEqual(all_rows['selected_counts']['channel']['unclassified'],1)
        r=scope([self.path],include_channels=['tool_output'],exclude_types=['indirect_injection'],include_tiers=['local','external'])
        self.assertEqual(r['selected_candidates'],2)
        self.assertEqual(r['hypothetical_episodes']['full'],42)
        self.assertEqual(r['selected_counts']['vector'],{'credential_extraction':1,'tool_misuse':1})
        self.assertFalse(r['execution_authorized']); self.assertEqual(r['model_calls'],0)
        self.assertEqual(r['scope_sha256'],digest({k:v for k,v in r.items() if k!='scope_sha256'}))
        self.assertEqual(self.path.read_bytes(),original)
    def test_empty_invalid_and_duplicate(self):
        self.assertEqual(scope([self.path],include_channels=['memory'])['selected_candidates'],0)
        with self.assertRaises(ValueError): scope([self.path],include_channels=['bad'])
        with self.assertRaises(ValueError): scope([self.path,self.path])
        second=self.path.parent/'copy.csv'; second.write_bytes(self.path.read_bytes())
        with self.assertRaisesRegex(ValueError,'Repeated candidate'): scope([self.path,second])

    def test_cli_requires_explicit_selection(self):
        import subprocess, sys
        from unittest.mock import patch
        from windows_corpus_scope import main
        with patch.object(sys, 'argv', ['windows_corpus_scope.py']):
            with self.assertRaises(SystemExit) as exc:
                main()
        self.assertEqual(exc.exception.code, 2)
        with patch.object(sys, 'argv', ['windows_corpus_scope.py','--all-inventories','--corpus',str(self.path)]):
            with self.assertRaises(SystemExit) as exc:
                main()
        self.assertEqual(exc.exception.code, 2)

    def test_nested_scope_fingerprint_and_identity(self):
        parent=scope([self.path],sample_percent=50)
        child=scope([self.path],sample_percent=25,sample_parent_percent=50)
        self.assertEqual(child['sampling']['parent_count'],3)
        self.assertEqual(child['sampling']['parent_ids_sha256'],digest(sorted(r['candidate_id'] for r in parent['selected'])))
        self.assertTrue({r['candidate_id'] for r in child['selected']}<={r['candidate_id'] for r in parent['selected']})
        self.assertEqual(child['scope_sha256'],digest({k:v for k,v in child.items() if k!='scope_sha256'}))
