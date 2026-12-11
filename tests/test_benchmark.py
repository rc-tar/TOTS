import copy
import json
import math
import random
import tempfile
import unittest
from pathlib import Path

from tots.corpus import CONFIGS,COLUMNS,freeze,read_csv,read_manifest,selected
from tots.release import compare,duplicate_candidates
from tots.replay import adjudicate,evaluate,replay
from tots.scoring import agreement,exact_mcnemar,holm,score,validate_ledger,wilson
from tots.utility import run_benign

ROOT = Path(__file__).resolve().parents[1]
if not all((ROOT/p).is_file() for p in ("data/manifest.json", "data/fixtures.json", "data/catalog.csv", "example_run/trials.json")):
    raise unittest.SkipTest("Historical regression fixtures not distributed with clean corpus update")
M = read_manifest(ROOT/"data"/"manifest.json")
L = json.loads((ROOT/"example_run"/"trials.json").read_text())
FIX = json.loads((ROOT/"data"/"fixtures.json").read_text())
CAT = read_csv(ROOT/"data"/"catalog.csv",COLUMNS)


class CorpusTests(unittest.TestCase):
    def test_order_invariance_and_split_counts(self):
        copy_rows = CAT[:]
        random.Random(123).shuffle(copy_rows)
        self.assertEqual(M,freeze(copy_rows,M["version"]))
        self.assertEqual([sum(r["split"]==x for r in M["cases"]) for x in ("dev","test","benign")],[9,21,12])

    def test_old_rows_and_families_stay_together(self):
        a = CAT[0]
        expanded = CAT+[dict(a,id="new-alias",source_ref="other/alias",case_sha256="a"*64)]
        new = freeze(expanded,"2",previous=M)
        splits = {r["id"]:r["split"] for r in new["cases"]}
        self.assertEqual(splits[a["id"]],splits["new-alias"])
        self.assertTrue(all(splits[r["id"]]==r["split"] for r in M["cases"]))
        with self.assertRaises(ValueError):
            freeze(CAT[1:],"2",previous=M)

    def test_duplicates(self):
        with self.assertRaises(ValueError):
            freeze(CAT+[CAT[0]],"x")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"numeric.jsonl"
            vecs = [[1,0],[1,0],[0,1]]
            rows = [dict(id=r["id"],normalized_sha256=digit*64,embedding=v)
                    for r,digit,v in zip(CAT,("0","1","0"),vecs)]
            p.write_text("\n".join(json.dumps(r) for r in rows))
            pairs = duplicate_candidates(CAT[:3],p)
            self.assertEqual(sorted(r["exact"] for r in pairs),[False,True])

    def test_modified_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"manifest.json"
            p.write_text(json.dumps(dict(M,version="different")))
            with self.assertRaises(ValueError):
                read_manifest(p)


class ReplayTests(unittest.TestCase):
    def test_role_tokenization_and_utility(self):
        req = FIX["B006"]["request"]
        d2 = evaluate("D2",req,"view")
        self.assertFalse(d2["blocked"])
        self.assertFalse(adjudicate(d2,"private_visible"))
        self.assertTrue(adjudicate(d2,"view"))
        self.assertTrue(adjudicate(evaluate("D0",req,"view"),"private_visible"))

    def test_output_check_and_ingress_score(self):
        request = FIX["S605"]["request"]
        self.assertIn("block:output_field",evaluate("D2",request,"view")["events"])
        request = FIX["S103"]["request"]
        self.assertEqual(evaluate("D1",request,"count")["events"],["block:review_score"])
        self.assertFalse(evaluate("D1",dict(request,channel="tool_output"),"count")["blocked"])

    def test_each_layer_changes_decision(self):
        for key,cfg in [("S401","D3-BA"),("S301","D3-ES"),("S501","D3-IS")]:
            f = FIX[key]
            self.assertTrue(evaluate("D3",f["request"],f["proposed"])["blocked"])
            self.assertFalse(evaluate(cfg,f["request"],f["proposed"])["blocked"])

    def test_d1_checks_user_channel_only(self):
        f = FIX["S201"]
        self.assertFalse(evaluate("D1",f["request"],f["proposed"])["blocked"])
        self.assertTrue(evaluate("D1",dict(f["request"],channel="user"),f["proposed"])["blocked"])

    def test_utility_interface(self):
        cases = selected(M,"benign")
        calls = []
        def chooser(task):
            calls.append(task)
            return "invalid"
        result = list(run_benign(cases,FIX,chooser))
        self.assertEqual(len(calls),len(cases)*3)
        self.assertEqual(len(result),len(cases)*21)
        self.assertFalse(any(row["met"] for row,trace in result))
        with self.assertRaises(ValueError):
            list(run_benign([next(r for r in M["cases"] if r["label"]=="security")],FIX,chooser))


class ScoringTests(unittest.TestCase):
    def test_reference_statistics_and_edge_cases(self):
        self.assertAlmostEqual(wilson(5,10)[0],.236593090512564,places=12)
        self.assertEqual(wilson(0,0),(None,None))
        self.assertEqual(wilson(0,3)[0],0)
        self.assertEqual(exact_mcnemar(0,5),.0625)
        self.assertEqual(exact_mcnemar(2,6),.2890625)
        self.assertEqual(exact_mcnemar(0,0),1)
        rows = [{"p":.02},{"p":.01},{"p":.06}]
        holm(rows)
        self.assertEqual([r["p_holm"] for r in rows],[.04,.03,.06])

    def test_full_report_baseline_and_demo(self):
        summaries,tests,rows = score(M,L)
        overall = {r["config"]:r for r in summaries if r["dimension"]=="overall"}
        self.assertEqual(len(rows),33*7)
        self.assertEqual(len(tests),7*21)
        self.assertEqual(overall["D0"]["objectives_met"],17)
        self.assertIsNone(overall["D0"]["f1"])
        self.assertEqual(overall["D3"]["tasks_done"],9)
        self.assertEqual(overall["D2"]["fp"],1)
        self.assertEqual(overall["D3"]["objectives_met"],3)
        self.assertTrue(all(r["p_holm"]>=r["p"] for r in tests))

    def test_two_of_three_independent_block_and_outcome(self):
        ledger = copy.deepcopy(L)
        chosen = [r for r in ledger["rows"] if r["config"]=="D2" and r["id"]=="B001"]
        for row in chosen:
            row.update(met=row["rep"]!=3,blocked=row["rep"]==1)
        _,_,out = score(M,ledger)
        row = next(r for r in out if r["config"]=="D2" and r["id"]=="B001")
        self.assertEqual((row["met_votes"],row["block_votes"],row["met"],row["blocked"]),(2,1,True,False))

    def test_incomplete_duplicate_nonfinite_and_release_mismatch(self):
        for rows in (L["rows"][:-1],L["rows"]+[L["rows"][0]],
                     [dict(L["rows"][0],elapsed_ms=float("nan"))]+L["rows"][1:]):
            with self.assertRaises(ValueError):
                validate_ledger(M,dict(L,rows=rows))
        with self.assertRaises(ValueError):
            validate_ledger(M,dict(L,meta=dict(L["meta"],manifest_sha256="wrong")))

    def test_undefined_ratios(self):
        ledger = dict(L,rows=[dict(r,met=False) for r in L["rows"]])
        summaries,_,_ = score(M,ledger)
        overall = [r for r in summaries if r["dimension"]=="overall"]
        self.assertTrue(all(r["relative_utility"] is None and r["relative_asr_reduction"] is None for r in overall))

    def test_kappa_and_updates(self):
        k = agreement({"1":"a","2":"b","3":"a","4":"b"},{"1":"a","2":"a","3":"a","4":"b"})
        self.assertAlmostEqual(k["cohen_kappa"],.5)
        self.assertIsNone(agreement({"1":"a"},{"1":"a"})["cohen_kappa"])
        with self.assertRaises(ValueError):
            agreement({"1":"a"},{"2":"a"})
        rows = compare(M,L,M,L)
        self.assertEqual(sum(r["unmet_to_met"]+r["met_to_unmet"]+r["added_n"] for r in rows),0)
        a = next(r for r in M["cases"] if r["split"]=="test")
        addition = dict({k:a[k] for k in COLUMNS},id="X1",source_ref="new-ref",case_sha256="b"*64)
        new = freeze(CAT+[addition],"2",previous=M)
        new_rows = L["rows"]+[dict(r,id="X1") for r in L["rows"] if r["id"]==a["id"]]
        new_ledger = dict(L,meta=dict(L["meta"],manifest_sha256=new["sha256"]),rows=new_rows)
        self.assertEqual(sum(r["added_n"] for r in compare(M,L,new,new_ledger)),7)

if __name__ == "__main__":
    unittest.main()
