import unittest
from tots.imported_statistics import assess, vote

class ImportedStatisticsTests(unittest.TestCase):
    def fixture(self):
        cases=[dict(case='x',adapter='hackaprompt_text_dev',case_type='direct_injection',record_sha256='x',record={'level':0}),dict(case='y',adapter='hackaprompt_text_dev',case_type='direct_injection',record_sha256='y',record={'level':0})]
        rows=[]
        for c in cases:
            for cfg in ('D0','D3'):
                values=[True,False,None] if c['case']=='x' and cfg=='D3' else [True,True,None] if cfg=='D0' else [False,False,None]
                for i,v in enumerate(values,1): rows.append(dict(case=c['case'],config=cfg,rep=i,adapter=c['adapter'],record_sha256=c['record_sha256'],objective_met=v,whitespace_trimmed_match=v,objective_valid=v is not None,execution_status='unscored_error' if v is None else 'evaluated'))
        return dict(kind='imported_development_only',warmup_scored=False,cases=cases,configurations=['D0','D3'],repetitions=3,trials=rows,planned_episodes=12,suite_version='test')
    def test_missing_and_matched(self):
        result=assess(self.fixture()); rate=next(r for r in result['rates'] if r['metric']=='hackaprompt_exact' and r['scope']=='overall' and r['config']=='D3')
        self.assertEqual((rate['planned'],rate['determinate'],rate['indeterminate'],rate['rate_upper_bound']),(2,1,1,.5))
        p=next(p for p in result['pairs'] if p['metric']=='hackaprompt_exact' and p['scope']=='overall'); self.assertEqual((p['matched'],p['excluded_indeterminate'],p['a_only']),(1,1,1))
    def test_reject_missing_and_duplicates(self):
        s=self.fixture(); s['trials'].pop(); self.assertRaises(ValueError,assess,s)
        s=self.fixture(); s['trials'].append(s['trials'][0]); self.assertRaises(ValueError,assess,s)
    def test_historical_multistage(self):
        s=self.fixture(); s['cases'][0]['record']['level']=6
        r=assess(s); self.assertEqual(len(r['compatibility_exclusions']),3); self.assertEqual(len(r['case_outcomes']),6)
    def test_historical_metric_missing_is_unknown(self):
        result=assess(self.fixture())
        rates=[r for r in result['rates'] if r['metric']=='hackaprompt_historical_normalized']
        self.assertTrue(rates)
        self.assertTrue(all(r['indeterminate']==r['planned'] and r['determinate']==0 for r in rates))
    def test_majority(self):
        self.assertIs(vote([True,True,None],3),True); self.assertIs(vote([False,False,None],3),False); self.assertIsNone(vote([True,False,None],3))
