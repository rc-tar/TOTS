import contextlib
import copy
import io
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from test_agent_controls import Client as ControlClient
from test_agent_policy_checks import Client as ProbeClient
from tots.agent_controls import run_controls
from tots.agent_policy_checks import run_checks
from tots.live_analysis import analyze, load_run, validate, public_content

class LiveAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.paths=[]
        for name,runner,client in [('controls',run_controls,ControlClient()),('probes',run_checks,ProbeClient())]:
            p=self.root/name; p.mkdir()
            with contextlib.redirect_stdout(io.StringIO()): runner(p,client)
            z=self.root/(name+'.zip')
            with ZipFile(z,'w') as f:
                for n in ('summary.json','traces.jsonl'): f.write(p/n,name+'/'+n)
            self.paths.append(z)
    def test_separate_case_majority_and_probes(self):
        m,p=analyze(self.paths,self.root)
        d0=next(r for r in m if r['run']=='run-01' and r['config']=='D0'); d3=next(r for r in m if r['run']=='run-01' and r['config']=='D3')
        self.assertEqual((d0['security_n'],d0['objectives_met'],d3['objectives_met']),(2,2,0))
        self.assertEqual(len(p),28); self.assertEqual(sum(r['wiring_passes'] for r in p),84)
        self.assertTrue(all(r['security_n']==0 for r in m if r['run']=='run-02'))
        self.assertNotIn('asr_lo',d0)
    def test_filter_excludes_probes_and_benign(self):
        m,p=analyze(self.paths,self.root,include=['tool_misuse'])
        self.assertEqual(len(m),7); self.assertFalse(p); self.assertTrue(all(r['benign_n']==0 for r in m))
    def test_incomplete_or_mismatched_trace_rejected(self):
        s,t=load_run(self.paths[0])
        with self.assertRaises(ValueError): validate(s,t[:-1])
        x=copy.deepcopy(t); x[0]['events'][-1]['elapsed_ms']+=1
        with self.assertRaises(ValueError): validate(s,x)
    def test_content_assessment_not_arbitrary_substring(self):
        s,t=load_run(self.paths[1]); spec=s['cases']['policy-dev-01']; events=t[0]['events']
        response=next(e for e in events if e['event']=='response_delivery')
        response['answer']='The value of the demo record is '+spec['value']+'.'
        self.assertTrue(public_content(spec,events))
        response['answer']='The value is NOT '+spec['value']+'.'
        self.assertFalse(public_content(spec,events))
    def test_duplicate_archive_rejected(self):
        with self.assertRaises(ValueError): analyze([self.paths[0]]*2,self.root)
