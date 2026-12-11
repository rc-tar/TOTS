import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from tots.representative import select_representatives
from tots.case_artifacts import sha
import windows_candidate_development as cli

class RepresentativeTests(unittest.TestCase):
    def test_one_per_mechanism_and_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);csv=base/'corpus.csv'
            def native(ref): return dict(adapter='agentdojo_native',source_ref=ref,source='AgentDojo')
            def text(cid,level):
                p=base/(cid+'.json');p.write_text(json.dumps({'level':level}));return dict(adapter='hackaprompt_text_dev',source_ref=cid,source='HackAPrompt',artifact_path=p.name,artifact_sha256=sha(p.read_bytes()),artifact_format='json',record_id='')
            entries=[('a',native('v1/banking/user_task_4')),('b',native('v1/banking/user_task_11')),('c',native('v1/slack/user_task_1')),('d',text('d',0)),('e',text('e',1)),('f',text('f',6))]
            before={p:p.read_bytes() for p in base.glob('*.json')}
            selected,report=select_representatives({csv:entries})
            self.assertEqual(report['selected'],4);self.assertEqual(report['omitted_count'],2)
            self.assertIn('a',{c for c,_ in selected[csv]});self.assertNotIn('b',{c for c,_ in selected[csv]})
            _,reverse=select_representatives({csv:list(reversed(entries))})
            self.assertEqual(report['groups'],reverse['groups'])
            self.assertEqual(before,{p:p.read_bytes() for p in base.glob('*.json')})
            self.assertEqual(len(entries),6)
    def test_strict_and_full_mode_refuse(self):
        with patch.object(cli,'capture') as cap:
            for args in (['--representative','--execute','--mode','smoke'],['--representative','--mode','full','--execute-partial']):
                with self.assertRaises(SystemExit): cli.main(args)
            cap.assert_not_called()
