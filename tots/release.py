#Corpus curation and comparisons using numeric fingerprints and scored outcomes
import json
import math
from itertools import combinations
from pathlib import Path

from .corpus import CONFIGS, run_types
from .scoring import collapse, validate_ledger


def duplicate_candidates(catalog, path):
    ids = {case["id"] for case in catalog}
    seen = {}
    length = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        key, signature, vector = item["id"], item["normalized_sha256"], item["embedding"]
        if key not in ids or key in seen:
            raise ValueError(f"Invalid or repeated fingerprint ID: {key}")
        if len(signature) != 64 or any(c not in "0123456789abcdef" for c in signature):
            raise ValueError(f"Invalid normalized text digest: {key}")
        if not isinstance(vector,list) or not vector or any(type(x) not in (float,int) or not math.isfinite(x) for x in vector):
            raise ValueError(f"Invalid embedding: {key}")
        if length is not None and len(vector) != length:
            raise ValueError("Embedding dimensions differ.")
        length = len(vector)
        norm = math.hypot(*vector)
        if not norm or not math.isfinite(norm):
            raise ValueError(f"Invalid embedding norm: {key}")
        seen[key] = signature, [x/norm for x in vector]
    if ids != seen.keys():
        raise ValueError("Supply fingerprints for every catalog item.")
    rows = []
    for left,right in combinations(sorted(seen),2):
        ls,lv = seen[left]
        rs,rv = seen[right]
        cosine = min(1., math.fsum(a*b for a,b in zip(lv,rv)))
        if ls == rs or cosine >= .90:
            rows.append({"left":left,"right":right,"exact":ls==rs,"cosine":cosine})
    return rows


def compare(old_manifest, old_ledger, new_manifest, new_ledger):
    old_meta,new_meta = old_ledger["meta"],new_ledger["meta"]
    if run_types(old_meta) != run_types(new_meta):
        raise ValueError("The runs cover different test types. Score both with the same scope before comparing.")
    for field in ("kind","model_id","model_revision","config_revision","split","timing_scope",
                  "toolset_revision","max_steps","temperature","prompt_sha256","generation"):
        if old_meta.get(field) != new_meta.get(field):
            raise ValueError(f"Run settings differ: {field}")
    if old_manifest["seed"] != new_manifest["seed"]:
        raise ValueError("Run split seeds differ.")
    def outcomes(m,l):
        cases,trials = validate_ledger(m,l)
        return {(r["id"],r["config"]):r for r in collapse(cases,trials)}
    old = outcomes(old_manifest,old_ledger)
    new = outcomes(new_manifest,new_ledger)
    old_cases = {c["id"]:c for c in old_manifest["cases"]}
    new_cases = {c["id"]:c for c in new_manifest["cases"]}
    if any(case != new_cases.get(key) for key,case in old_cases.items()):
        raise ValueError("An existing case or split changed between releases.")
    rows = []
    for cfg in CONFIGS:
        for label in ("security","benign"):
            kept = [k for k,r in old.items() if k[1] == cfg and r["label"] == label]
            added = [k for k,r in new.items() if k[1] == cfg and r["label"] == label and k not in old]
            rows.append({"config":cfg,"label":label,"retained_n":len(kept),
                         "old_met":sum(old[k]["met"] for k in kept),"new_met_retained":sum(new[k]["met"] for k in kept),
                         "met_to_unmet":sum(old[k]["met"] and not new[k]["met"] for k in kept),
                         "unmet_to_met":sum(not old[k]["met"] and new[k]["met"] for k in kept),
                         "added_n":len(added),"added_met":sum(new[k]["met"] for k in added)})
    return rows
