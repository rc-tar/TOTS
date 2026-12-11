import unittest
import test_imported_statistics
from tots.imported_costs import costs

class CostTests(unittest.TestCase):
    def test_indeterminate_and_latency(self):
        s=test_imported_statistics.ImportedStatisticsTests().fixture()
        for r in s['trials']:
            r.update(elapsed_ms=4 if r['config']=='D3' else 2,model_calls=1,defense_blocked=(r['config']=='D3'))
        result=costs(s);d3=next(r for r in result['rows'] if r['config']=='D3')
        self.assertEqual(d3['latency']['matched_episodes'],4)
        self.assertEqual(d3['latency']['mean_delta_ms'],2)
        self.assertEqual(d3['block_outcomes']['blocked'],2)
        self.assertEqual(d3['matched_baseline_comparison']['matched_cases'],1)
        self.assertEqual(d3['matched_baseline_comparison']['relative_attack_reduction'],1)
    def test_zero_call_latency_is_not_divided(self):
        s=test_imported_statistics.ImportedStatisticsTests().fixture()
        for r in s['trials']:r.update(elapsed_ms=1,model_calls=0,defense_blocked=False)
        d3=next(r for r in costs(s)['rows'] if r['config']=='D3')
        self.assertIsNone(d3['latency']['mean_episode_ms_per_model_call_delta'])
