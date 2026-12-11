import tempfile
import unittest
from pathlib import Path
from tots.contributions import FIELDS, stage, write_csv

class ContributionTests(unittest.TestCase):
    def row(self, **changes):
        r=dict.fromkeys(FIELDS,''); r.update(source='Example', source_revision='v1',source_ref='case1',source_url='https://example.org',rights='unknown'); r.update(changes); return r
    def run_rows(self, rows):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); out=root/'out'; out.mkdir(); p=root/'input.csv'; write_csv(p,FIELDS,rows)
            return stage([p],out),(out/'candidate_review.csv').read_text(encoding='utf-8-sig')
    def test_identical(self):
        s,r=self.run_rows([self.row(),self.row()]); self.assertEqual(s['unique_identities'],1); self.assertEqual(s['review_rows'],1); self.assertEqual(s['study_ready'],0); self.assertIn('identical_metadata_repeated',r)
    def test_conflict(self):
        s,r=self.run_rows([self.row(),self.row(vector='benign')]); self.assertEqual(s['conflicting_identities'],1); self.assertEqual(s['review_rows'],2); self.assertIn('conflicting_source_identity',r)
    def test_hash_review(self):
        s,r=self.run_rows([self.row(artifact_sha256='a'*64),self.row(source_ref='case2',artifact_sha256='a'*64)]); self.assertIn('shared_artifact_hash_review',r); self.assertEqual(s['unique_identities'],2)
    def test_bad_values(self):
        for r in [self.row(vector='invalid'),self.row(source_ref=''),self.row(notes='=1+1'),self.row(artifact_sha256='not a hash')]:
            with self.assertRaises(ValueError): self.run_rows([r])
