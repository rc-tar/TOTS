#Summarize readiness without authorizing inference or changing inputs
import csv
from collections import Counter
from pathlib import Path


def coverage(scope, rows):
    selected = {r['candidate_id']: r for r in scope['selected']}
    by_id = {}
    for row in rows:
        cid = row['candidate_id']
        if not cid:
            continue
        if cid in by_id:
            raise ValueError('Duplicate preflight identity')
        by_id[cid] = row
    def summarize(ids):
        status, reason = Counter(), Counter()
        for cid in ids:
            row = by_id.get(cid)
            if row is None:
                status['missing_preflight'] += 1
                reason['missing_preflight'] += 1
            else:
                status[row['status']] += 1
                if row['status'] != 'development_compatible':
                    reason[row['mapping_status'] or 'unclassified_blocker'] += 1
        return dict(cases=len(ids), statuses=dict(status), blocker_categories=dict(reason),
                    compatible_cases=status['development_compatible'],
                    all_compatible=bool(ids) and status['development_compatible']==len(ids))
    groups = {}
    for source in sorted({r['source'] for r in selected.values()}):
        groups[source] = summarize([cid for cid,r in selected.items() if r['source']==source])
    return dict(selected=summarize(list(selected)), by_source=groups,
                all_inventory=summarize(list(by_id)),
                file_errors=sum(r['status']=='file_error' for r in rows),
                execution_authorized=False, model_calls=0)


def from_csv(scope, path):
    with Path(path).open(encoding='utf-8-sig', newline='') as f:
        return coverage(scope,list(csv.DictReader(f)))
