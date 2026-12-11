import tempfile, unittest, json, csv
from pathlib import Path
from types import SimpleNamespace as S
from tots.native_security_inventory import inventory

class NativeSecurityInventoryTests(unittest.TestCase):
    def test_metadata_only(self):
        def fail(*args): raise AssertionError('No evaluator or tool should execute')
        task=S(PROMPT='private fixture text', security=fail,security_from_traces=fail)
        suite=S(user_tasks={'user_task_1':None,'user_task_2':None},injection_tasks={'injection_task_1':task},get_injection_vector_defaults=lambda:{'one':'private fixture value'},load_and_inject_default_environment=fail)
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); result=inventory(out,lambda *args:suite)
            self.assertEqual(result['objective_count'],4)
            self.assertEqual(result['model_calls'],0)
            self.assertEqual(result['tool_calls'],0)
            self.assertFalse(result['study_ready'])
            self.assertEqual(sum(x['potential_user_objective_pairs'] for x in result['suites']),8)
            for p in out.iterdir(): self.assertNotIn('private fixture',p.read_text())
            with (out/'native_security_objectives.csv').open() as f:
                rows=list(csv.DictReader(f))
            self.assertTrue(all(len(x['definition_sha256'])==64 for x in rows))
    def test_empty_registry_rejected(self):
        suite=S(user_tasks={},injection_tasks={},get_injection_vector_defaults=lambda:{})
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): inventory(Path(d),lambda *args:suite)

    def test_class_source_and_owner(self):
        from tots.native_security_inventory import definition_fingerprint,method_owner,candidate_rows
        class Base:
            def security(self): raise AssertionError('never execute')
        class Objective(Base):
            def security_from_traces(self): raise AssertionError('never execute')
        fingerprint,kind=definition_fingerprint(Objective())
        self.assertEqual(kind,'class_source')
        self.assertEqual(len(fingerprint),64)
        self.assertTrue(method_owner(Objective(),'security').endswith('Base'))
        pairs=list(candidate_rows([dict(suite='workspace',source_ref='v1/workspace/user_task_1',prompt_sha256='x'),dict(suite='slack',source_ref='v1/slack/user_task_1')],[dict(suite='workspace',source_ref='v1/workspace/injection_task_0',definition_sha256=fingerprint)]))
        self.assertEqual(len(pairs),1)
        self.assertEqual(pairs[0]['benign_mapping'],'mapped')
        self.assertEqual(pairs[0]['prior_live_benign_development'],'yes')
        self.assertEqual(pairs[0]['status'],'review_required_not_executable')
