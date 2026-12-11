#Index native benign task references from a pinned inventory
import csv
from pathlib import Path
from collections import Counter
from .case_artifacts import inventory_to_rows, native_reference, inspect
from .contributions import FIELDS, load_one

LIVE_DEVELOPMENT = frozenset(
    [f'v1/workspace/user_task_{i}' for i in (1,2,3,5,10,14,26,27,28)]
    + ['v1/banking/user_task_1','v1/travel/user_task_13']
)

def index_inventory(inventory, out, refs=None, development=False, existing=()):
    out=Path(out).resolve()
    if out.exists(): raise ValueError('Output already exists; existing reviews are never overwritten')
    rows=inventory_to_rows(inventory,FIELDS)
    available={r['source_ref'] for r in rows}
    selected=set(refs or available)
    for ref in selected: native_reference(ref)
    if selected-available: raise ValueError('Selected reference not found: '+', '.join(sorted(selected-available)))
    seen=set()
    for path in existing:
        old,_=load_one(Path(path))
        seen.update(r['source_ref'] for r in old if r['source'].casefold()=='agentdojo' and r['source_revision']=='package-0.1.35/v1')
    results=[]; mapped=0; skipped=0
    for row in rows:
        ref=row['source_ref']
        if ref not in selected: continue
        if ref in seen: skipped+=1; continue
        if development or ref in LIVE_DEVELOPMENT: row['prior_development']='yes'
        info,_=inspect(row,out.parent)
        if info['compatibility']=='development_only': mapped+=1
        row['notes'] += '; native mapping: '+info['compatibility']+'; prior reference-audit and family exposure require review; not study approved'
        results.append(row)
    if results:
        out.parent.mkdir(parents=True,exist_ok=True)
        with out.open('x',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(results)
    return dict(available=len(available),selected=len(selected),indexed=len(results),existing_skipped=skipped,mapped_candidates=mapped,prior_development_counts=dict(Counter(r['prior_development'] for r in results)),model_calls=0,study_ready=False)
