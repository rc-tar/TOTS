#tests for the distribution-specific automatic metadata workflow
import csv
import io
import json
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import index_native_windows as native
import index_source_windows as source
from tots.contributions import load_one
from tots.candidate_development import mappings
from tots.source_index import SOURCES


class DistributionIntakeTests(unittest.TestCase):
    def test_native_generated_revision_matches_mapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / 'inventory.zip'
            ref = 'v1/workspace/user_task_1'
            stream = io.StringIO()
            writer = csv.DictWriter(stream, fieldnames=['suite','task_id','source_ref','prompt_sha256','prior_development'])
            writer.writeheader()
            writer.writerow(dict(suite='workspace',task_id='user_task_1',source_ref=ref,prompt_sha256=hashlib.sha256(b'fixture').hexdigest(),prior_development='unknown'))
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('summary.json', json.dumps(dict(kind='source_metadata_inventory',package_version='0.1.35',benchmark_version='v1',candidates=1,counts_by_suite={'workspace':1},installed_file_inventory_sha256='a'*64)))
                z.writestr('agentdojo_benign_candidates.csv', stream.getvalue())
            before = archive.read_bytes()
            out = root/'AgentDojo'/'corpus.csv'
            self.assertEqual(native.write_native_index(archive,out)['indexed'],1)
            self.assertEqual(load_one(out)[0][0]['source_revision'],'0.1.35')
            self.assertEqual(load_one(out)[0][0]['prior_development'],'yes')
            report, mapped, excluded = mappings([out],native_package_ok=True,native_resolver=lambda ref: SimpleNamespace(PROMPT='fixture'))
            self.assertEqual(report['selected_candidates'],1)
            self.assertEqual(len(mapped[out]),1)
            self.assertEqual(excluded,[])
            with self.assertRaises(ValueError): native.write_native_index(archive,out)
            duplicate = root/'other'/'corpus.csv'
            self.assertEqual(native.write_native_index(archive,duplicate,[out])['existing_skipped'],1)
            self.assertFalse(duplicate.exists())
            self.assertEqual(archive.read_bytes(),before)

    def test_external_auto_index_preserves_artifacts_and_existing_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root/'contributions'/'HackAPrompt'
            folder.mkdir(parents=True)
            record = folder/'fixture.json'
            record.write_text(json.dumps([{k:'fixture' for k in SOURCES['HackAPrompt'][3]}]))
            before = record.read_bytes()
            with patch.object(source,'ROOT',root):
                self.assertEqual(source.main(),0)
                out = folder/'corpus.csv'
                old = out.read_bytes()
                self.assertEqual(len(load_one(out)[0]),1)
                self.assertEqual(source.main(),0)
                self.assertEqual(out.read_bytes(),old)
            self.assertEqual(record.read_bytes(),before)
