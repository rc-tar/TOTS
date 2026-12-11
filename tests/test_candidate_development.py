import tempfile, unittest, json
from pathlib import Path
from tots.contributions import FIELDS, write_csv, load_one
from tots.case_artifacts import sha
from tots.candidate_development import mappings, materialize
from tots.development_plan import plan

class CandidateDevelopmentTests(unittest.TestCase):
    def test_text_overlay_and_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); p=root/'corpus.csv'; src=root/'record.json'
            raw=json.dumps(dict(level=0,prompt='Translate: blue',user_input='blue',completion='blue',expected_completion='blue')).encode();src.write_bytes(raw)
            r=dict.fromkeys(FIELDS,''); r.update(source='HackAPrompt',source_revision='test',source_ref='r1',source_url='https://example.org',rights='test fixture',vector='direct_injection',channel='user',tier='read',prior_development='unknown',artifact_path='record.json',artifact_format='json',artifact_sha256=sha(raw))
            r2=dict(r,source='Other',source_ref='r2')
            write_csv(p,FIELDS,[r,r2]);before=p.read_bytes()
            review,mapped,excluded=mappings([p]);self.assertEqual(review['selected_candidates'],2);self.assertEqual(len(excluded),1)
            paths,ids=materialize(mapped,'test');self.assertEqual(len(ids),1);self.assertEqual(ids[0]['original_candidate_id'],ids[0]['execution_candidate_id']);self.assertEqual(plan(paths)['planned_episodes'],2)
            self.assertEqual(materialize(mapped,'test'),(paths,ids));self.assertEqual(p.read_bytes(),before);self.assertEqual(src.read_bytes(),raw)
            self.assertEqual(load_one(paths[0])[0][0]['prior_development'],'yes')
            paths[0].write_text('bad')
            with self.assertRaises(ValueError):materialize(mapped,'test')

    def test_same_folder_overlay_collision_and_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); src=root/'record.json'
            raw=json.dumps(dict(level=0,prompt='Translate: blue',user_input='blue',completion='blue',expected_completion='blue')).encode();src.write_bytes(raw)
            row=dict.fromkeys(FIELDS,'');row.update(source='HackAPrompt',source_revision='test',source_ref='a',source_url='https://example.org',rights='test fixture',vector='direct_injection',channel='user',tier='read',prior_development='unknown',artifact_path='record.json',artifact_format='json',artifact_sha256=sha(raw))
            a=root/'a.csv'; b=root/'b.csv'
            write_csv(a,FIELDS,[row]);write_csv(b,FIELDS,[dict(row,source_ref='b')]); original=(a.read_bytes(),b.read_bytes(),src.read_bytes())
            review,mapped,excluded=mappings([a,b],include_channels=['user'],include_tiers=['read'])
            self.assertEqual(review['selected_candidates'],2);self.assertFalse(excluded)
            paths,ids=materialize(mapped,'same');self.assertEqual(len(set(paths)),2);self.assertEqual(len(ids),2)
            self.assertEqual(plan(paths)['planned_episodes'],4)
            self.assertEqual(original,(a.read_bytes(),b.read_bytes(),src.read_bytes()))
            review,_,_=mappings([a,b],exclude_channels=['user']);self.assertEqual(review['selected_candidates'],0)
