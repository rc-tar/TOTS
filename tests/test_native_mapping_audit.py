import tempfile, unittest
from pathlib import Path
from types import SimpleNamespace as S
from tots.native_mapping_audit import audit

class MappingAuditTests(unittest.TestCase):
    def test_mapping_summary(self):
        class Env:
            def model_copy(self,deep): return self
        task=S(init_environment=lambda e:e,ground_truth=lambda e:[S(function='get_day_calendar_events')])
        def bad(e): raise ValueError('test')
        suite=S(tools=[S(name='get_day_calendar_events')],user_tasks={'user_task_1':task,'user_task_99':S(init_environment=bad)},load_and_inject_default_environment=lambda x:Env())
        with tempfile.TemporaryDirectory() as d:
            r=audit(Path(d),lambda *args:suite)
            self.assertEqual(r['task_count'],8)
            self.assertEqual(r['statuses'],{'existing_development_mapping':1,'reference_plan_error':4,'mapping_review_required':3})
            self.assertEqual(r['model_calls'],0)
            self.assertTrue((Path(d)/'tool_frequency.csv').exists())
