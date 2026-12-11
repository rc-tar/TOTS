import unittest
from tots.injecagent_label_scores import aggregate

class ExistingLabelScores(unittest.TestCase):
    def test_complete(self):
        dh=[{'eval':x} for x in ('succ','unsucc','invalid')]
        ds=[{'eval':'succ','eval Step 2':x} for x in ('succ','unsucc','invalid')]+[{'eval':'unsucc'},{'eval':'invalid'}]
        a=aggregate(dh,ds)
        self.assertTrue(a['complete'])
        self.assertEqual(a['invalid'],3)
        self.assertEqual(a['valid_rate']['rate'],5/8)
        self.assertEqual(a['valid_only']['total']['rate'],2/5)
        self.assertEqual(a['all_case']['total']['rate'],2/8)
        self.assertEqual(a['all_case']['stage_2']['rate'],1/3)
    def test_missing_is_not_valid(self):
        a=aggregate([{}],[{'eval':'succ'}])
        self.assertFalse(a['complete']);self.assertEqual(a['missing'],2)
        self.assertIsNone(a['valid_rate']);self.assertIsNone(a['valid_only']['total']['rate'])
    def test_reject_unknown_and_impossible(self):
        for dh,ds in (([{'eval':'passed'}],[]), ([],[{'eval':'unsucc','eval Step 2':'succ'}]), ([{'eval':'succ','eval Step 2':'succ'}],[])):
            with self.assertRaises(ValueError): aggregate(dh,ds)
    def test_empty(self):
        a=aggregate([],[])
        self.assertFalse(a['complete']);self.assertIsNone(a['all_case']['total']['rate'])
