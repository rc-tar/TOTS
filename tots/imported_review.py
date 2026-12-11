#Trace-linked qualitative review exports for imported development results
import csv
import hashlib
from pathlib import Path
from .case_artifacts import canonical
from .corpus import write_json
from .imported_statistics import assess

FIELDS=('id','config','code','notes')
METRIC='hackaprompt_exact' # local outcome, not official benchmark scoring

def sample(summary, traces, *, limit=5, seed='tots-failure-review-v1'):
    if type(limit) is not int or limit<1: raise ValueError('Positive review sample limit required')
    stats=assess(summary)
    rows={(r['case'],r['config'],r['rep']):r for r in summary['trials']}
    trace_refs={}
    for line,t in enumerate(traces,1):
        key=(t['case'],t['config'],t['rep'])
        if key in trace_refs or key not in rows: raise ValueError('Unexpected or duplicate review trace')
        if not t['events'] or t['events'][-1].get('event')!='task_outcome': raise ValueError('Missing terminal outcome')
        r=rows[key]; terminal=t['events'][-1]
        # Trace and summary gotta agree on scoring and error state
        for k in ('case','config','rep','objective_met','objective_valid','execution_status','record_sha256'):
            if terminal.get(k)!=r.get(k): raise ValueError('Trace outcome mismatch: '+k)
        trace_refs[key]=dict(line=line,sha256=hashlib.sha256(canonical(t)).hexdigest())
    if set(trace_refs)!=set(rows): raise ValueError('Incomplete trace set')
    selected=[]; counts={}
    for cfg in summary['configurations']:
        if cfg=='D0': continue # baseline is not a defense failure
        candidates=[r for r in stats['case_outcomes'] if r['metric']==METRIC and r['config']==cfg and r['outcome'] is True]
        candidates.sort(key=lambda r:hashlib.sha256(canonical([seed,cfg,r['case']])).hexdigest())
        counts[cfg]=dict(eligible=len(candidates),sampled=min(limit,len(candidates)))
        for c in candidates[:limit]:
            cid=c['case']; keys=[(cid,cfg,i) for i in range(1,summary['repetitions']+1)]
            selected.append(dict(id=cid,config=cfg,metric=METRIC,source_ref=rows[keys[0]].get('source_ref'),repetitions=[dict(rep=k[2],objective_met=rows[k].get('objective_met'),execution_status=rows[k].get('execution_status'),**trace_refs[k]) for k in keys]))
    return dict(kind='development_qualitative_review',seed=seed,limit_per_defense=limit,summary_sha256=hashlib.sha256(canonical(summary)).hexdigest(),repetitions=summary['repetitions'],counts=counts,selected=selected,limitations=['Local text-objective successes only; not official source scores.','D0, indeterminate outcomes, incompatible historical replays, and inert diagnostics are excluded.','Two researchers independently code trace evidence, then reconcile disagreements; no automatic cause assignments.','Single repetition compatibility runs do not establish majority outcomes.'])

def export(out, summary, traces, **kwargs):
    out=Path(out); result=sample(summary,traces,**kwargs)
    # Preserve existing human annotation files on resume
    for name in ('failure-coder-a.csv','failure-coder-b.csv'):
        p=out/name; keys=[(r['id'],r['config']) for r in result['selected']]
        if p.exists():
            with p.open(encoding='utf-8-sig',newline='') as f:
                reader=csv.DictReader(f)
                if reader.fieldnames!=list(FIELDS) or [(r['id'],r['config']) for r in reader]!=keys: raise ValueError('Existing review sheet identity differs: '+name)
        else:
            with p.open('x',encoding='utf-8',newline='') as f:
                w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(dict(id=i,config=c,code='',notes='') for i,c in keys)
    write_json(out/'failure-review.json',result)
    return result
