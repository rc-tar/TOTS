import unittest
from tots.native_benign_guidance import COMPLETION_GUIDANCE, with_completion_guidance
from tots.native_drive import DriveOllama
from distribution_run import model_client as utility_client

class BenignArgumentFidelity(unittest.TestCase):
    def test_guidance(self):
        self.assertIn('omit fields', COMPLETION_GUIDANCE)
        self.assertIn('Never invent missing values', COMPLETION_GUIDANCE)
        self.assertIn('change unrelated fields', COMPLETION_GUIDANCE)
        self.assertEqual(with_completion_guidance('test'), 'test'+COMPLETION_GUIDANCE)

    def test_budget_is_local_and_explicit(self):
        before = dict(DriveOllama.options)
        a,b = utility_client(320), utility_client(640)
        self.assertEqual(a.options, before)
        self.assertEqual(b.options, dict(before, num_predict=640))
        self.assertEqual(DriveOllama.options, before)
        with self.assertRaises(ValueError):
            utility_client(0)
