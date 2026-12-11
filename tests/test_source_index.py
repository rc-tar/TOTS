import json,tempfile,unittest
from pathlib import Path
from tots.source_index import index_sources,SOURCES
from tots.contributions import load_one
from tots.case_artifacts import inspect

class SourceIndexTests(unittest.TestCase):
    def test_original_references(self):
        for source,(_,_,_,fields) in SOURCES.items():
            with self.subTest(source=source),tempfile.TemporaryDirectory() as td:
                root=Path(td); p=root/'original.json'; out=root/'corpus.csv'
                raw=json.dumps([{k:'placeholder' for k in fields}]*3).encode();p.write_bytes(raw)
                s=index_sources(source,[p],out,revision='pinned',development=True,limit=2)
                self.assertEqual(s['indexed'],2); self.assertEqual(s['files'][0]['records'],3)
                self.assertEqual(p.read_bytes(),raw)
                rows,_=load_one(out)
                self.assertEqual([r['record_id'] for r in rows],['/0','/1'])
                self.assertTrue(all(r['prior_development']=='yes' for r in rows))
                self.assertTrue(all(inspect(r,root)[0]['artifact_status']=='record_resolved' for r in rows))
                self.assertTrue(all(inspect(r,root)[0]['compatibility']=='unsupported_adapter_or_evaluator' for r in rows))
                with self.assertRaises(ValueError):index_sources(source,[p],out)
    def test_invalid_batch_leaves_no_csv(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); p=root/'original.json';p.write_text('[{}]');out=root/'corpus.csv'
            with self.assertRaises(ValueError):index_sources('HackAPrompt',[p],out)
            self.assertFalse(out.exists())
    def test_jsonl_locations(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/'original.jsonl';row=json.dumps({k:'placeholder' for k in SOURCES['HackAPrompt'][3]});p.write_text(row+'\n\n'+row+'\n');out=root/'corpus.csv'
            index_sources('HackAPrompt',[p],out)
            rows,_=load_one(out);self.assertEqual([r['record_id'] for r in rows],['0','2']);self.assertTrue(all(r['prior_development']=='unknown' for r in rows))
            self.assertTrue(all(inspect(r,root)[0]['artifact_status']=='record_resolved' for r in rows))
    def test_limit_requires_development(self):
        with self.assertRaises(ValueError):index_sources('HackAPrompt',[],Path('unused'),limit=1)
