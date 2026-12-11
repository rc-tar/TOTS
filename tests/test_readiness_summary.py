import unittest
from tots.readiness_summary import coverage

class ReadinessTests(unittest.TestCase):
    def test_selected_does_not_hide_unchecked_cases(self):
        scope={'selected':[{'candidate_id':'a','source':'one'},{'candidate_id':'b','source':'two'}]}
        rows=[dict(candidate_id='a',status='development_compatible',mapping_status='development_only'),dict(candidate_id='c',status='blocked',mapping_status='unsupported_adapter_or_evaluator')]
        r=coverage(scope,rows)
        self.assertEqual(r['selected']['compatible_cases'],1)
        self.assertEqual(r['selected']['statuses']['missing_preflight'],1)
        self.assertEqual(r['all_inventory']['blocker_categories']['unsupported_adapter_or_evaluator'],1)
        self.assertFalse(r['execution_authorized'])
        self.assertFalse(r['selected']['all_compatible'])
    def test_duplicate_ids(self):
        row=dict(candidate_id='a',status='blocked',mapping_status='unknown')
        with self.assertRaises(ValueError):coverage({'selected':[]},[row,row])
