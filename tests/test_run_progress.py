import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from tots import imported_development as imp
from tots.checkpoint import save_episode
from test_imported_development import Client

class ProgressTests(unittest.TestCase):
    def test_interrupt_after_commit_and_resume(self):
        case=dict(case='a',source_ref='a',case_type='benign',adapter='toy_inventory',record_sha256='fixture')
        def execute(c,r,g,chat):
            row=dict(case=c['case'],rep=r,config=g,case_type='benign',utility_pass=True,defense_blocked=False,elapsed_ms=1,adapter=c['adapter'],record_sha256=c['record_sha256'])
            return row,dict(case=c['case'],rep=r,config=g,events=[dict(event='task_outcome',**row)])
        def interrupted_save(*args):
            save_episode(*args)
            raise KeyboardInterrupt()
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)
            def progress(): return json.loads((out/'run-progress.json').read_text())
            with patch.object(imp,'load_cases',return_value=[case]),patch.object(imp,'execute',side_effect=execute):
                with patch.object(imp,'save_episode',side_effect=interrupted_save):
                    with self.assertRaises(KeyboardInterrupt): imp.run([],out,Client(),mode='smoke')
                p=progress();self.assertEqual(p['status'],'interrupted');self.assertEqual(p['saved_measured_episodes'],1);self.assertEqual(p['remaining_measured_episodes'],1)
                self.assertEqual(json.loads((out/'run-error.json').read_text())['status'],'interrupted')
                self.assertFalse((out/'summary.json').exists())
                result=imp.run([],out,Client(),mode='smoke');self.assertEqual(len(result['trials']),2)
                p=progress();self.assertEqual(p['status'],'all_episodes_saved');self.assertEqual(p['saved_at_invocation_start'],1);self.assertEqual(p['newly_saved_measured_episodes'],1);self.assertEqual(p['remaining_measured_episodes'],0)
    def test_warmup_excluded(self):
        from tots.run_progress import Progress
        with tempfile.TemporaryDirectory() as td:
            p=Progress(td,21,0,True,False)
            self.assertIsNone(p.publish('running')['estimated_remaining_seconds'])
            p.warmup_saved=True
            r=p.publish('running');self.assertEqual(r['saved_measured_episodes'],0);self.assertTrue(r['warmup_saved'])
            self.assertFalse(list(Path(td).glob('.progress-*')))
