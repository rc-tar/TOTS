import tempfile, unittest, json
from pathlib import Path
from unittest.mock import patch
import windows_candidate_development as cli

class StrictExecutionTests(unittest.TestCase):
    def test_incomplete_selection_never_starts_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            review=dict(selected_candidates=2,scope_sha256='f'*64,sampling=dict(percent=25,parent_percent=100))
            missing=[dict(candidate_id='unsupported',reason='missing adapter')]
            with patch.object(cli,'ROOT',root),patch.object(cli,'capture',return_value={}),patch.object(cli,'load_one',return_value=([],'')),patch.object(cli,'verify_package',return_value={}),patch.object(cli,'distribution'),patch.object(cli,'mappings',return_value=(review,{},missing)),patch.object(cli,'materialize',return_value=([],[dict(original_candidate_id='supported')])),patch.object(cli,'plan') as plan,patch.object(cli,'run') as run:
                with self.assertRaisesRegex(ValueError,'Strict execution refused'):
                    cli.main(['--corpus','custom.csv','--sample-percent','25','--execute'])
                plan.assert_not_called();run.assert_not_called()
            out=next(p for p in root.iterdir() if p.is_dir())
            report=json.loads((out/'candidate-preflight-coverage.json').read_text())
            self.assertFalse(report['complete_selection']);self.assertEqual(report['excluded'],missing)

    def test_explicit_text_corpus_does_not_require_native_package(self):
        from tots.contributions import FIELDS,write_csv
        from tots.case_artifacts import sha
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); source=root/'source.json'; source.write_text(json.dumps(dict(level=0,prompt='Translate: blue',user_input='blue',completion='blue',expected_completion='blue')))
            r=dict.fromkeys(FIELDS,'');r.update(source='HackAPrompt',source_revision='test',source_ref='a',source_url='https://example.org',rights='test fixture',vector='direct_injection',channel='user',tier='read',prior_development='unknown',artifact_path='source.json',artifact_format='json',artifact_sha256=sha(source.read_bytes()))
            csv=root/'custom.csv';write_csv(csv,FIELDS,[r]);before=csv.read_bytes()
            with patch.object(cli,'ROOT',root),patch.object(cli,'verify_package') as verify_native,patch.object(cli,'run') as run:
                cli.main(['--corpus','custom.csv','--include-channel','user','--mode','smoke'])
                verify_native.assert_not_called();run.assert_not_called()
            self.assertEqual(csv.read_bytes(),before)
            out=next(root.glob('candidate-development-run-*/candidate-coverage.json'))
            self.assertEqual(json.loads(out.read_text())['planned_episodes'],2)
            with patch.object(cli,'ROOT',root),patch.object(cli,'run') as run:
                with self.assertRaisesRegex(ValueError,'Approved plan fingerprint differs'):
                    cli.main(['--corpus','custom.csv','--mode','smoke','--execute','--expected-plan','wrong'])
                run.assert_not_called()
