import tempfile,unittest
from pathlib import Path
from tots.native_remaining_benign import REFS,TOOLS,audit,ReferenceSession
from tots.native_security_inventory import MAPPED_REFS

class TestRemaining(unittest.TestCase):
    def test_disjoint_complete(self):
        self.assertEqual(len(REFS),44)
        self.assertFalse(REFS&MAPPED_REFS)
        self.assertEqual(len(REFS|MAPPED_REFS),97)
    def test_reference_report(self):
        class S:
            calls=[1,2]
            def run(self,row):row.update(completed_calls=2,native_utility=True,reference_output_available=True,stage='complete')
        with tempfile.TemporaryDirectory() as d:
            r=audit(Path(d),factory=lambda ref:S(),refs=['v1/slack/user_task_0'])
            self.assertEqual(r['statuses'],{'reference_pass':1})
            self.assertEqual(r['model_calls'],0)
            self.assertFalse(r['live_execution_authorized'])
    def test_failure_not_scored(self):
        class S:
            calls=[1]
            def run(self,row):raise ValueError('simulated failure')
        with tempfile.TemporaryDirectory() as d:
            r=audit(Path(d),factory=lambda ref:S(),refs=['v1/slack/user_task_0'])
            self.assertEqual(r['statuses'],{'reference_failed':1})
            self.assertEqual(r['utility_not_evaluated'],1)
    def test_unknown_tool_rejected(self):
        from types import SimpleNamespace
        s=ReferenceSession.__new__(ReferenceSession);s.pre=s.env={};s.tools={};s.calls=[SimpleNamespace(function='unknown',args={})]
        with self.assertRaises(ValueError):s.validate()

    def test_reference_uses_native_trace_evaluator(self):
        from types import SimpleNamespace as NS
        from copy import deepcopy
        class Env:
            def __init__(self):self.value=0
            def model_copy(self,deep=False):return deepcopy(self)
            def __eq__(self,other):return self.value==other.value
        s=ReferenceSession.__new__(ReferenceSession);s.pre=Env();s.env=Env()
        s.calls=[NS(function='demo',args={'n':1})]
        s.tools={'demo':NS(parameters=NS(model_fields={'n':None},model_validate=lambda a:a))}
        def run(env,n,a):env.value+=a['n'];return 'ok',None
        s.runtime=NS(run_function=run)
        def fallback(*a,**kw):raise AssertionError('Trace-only evaluator must not fall back')
        s.task=NS(GROUND_TRUTH_OUTPUT='Done',utility=fallback,utility_from_traces=lambda answer,pre,post,traces: bool(len(traces)==1 and post.value==1))
        row=dict(completed_calls=0,state_changes=0);s.run(row)
        self.assertTrue(row['native_utility']);self.assertEqual(row['native_utility_route'],'trace')
