#Report every imported-development compatibility blocker, without inference
import csv
from collections import Counter
from pathlib import Path
from . import __version__
from .contributions import load_one
from .case_artifacts import inspect
from .imported_development import load_case, PROFILES
from .corpus import write_json


def audit(paths, out, mode='smoke'):
    rows=[]; loaded=[]
    for path in sorted({Path(p).resolve() for p in paths}):
        try:
            records,h=load_one(path)
            if not records: raise ValueError('No contribution rows')
            loaded.extend((r,path,h) for r in records)
        except (ValueError,OSError,UnicodeError,csv.Error) as e:
            rows.append(dict(input_file=str(path),input_row='',source_ref='',vector='',candidate_id='',status='file_error',issue=str(e),artifact_status='',record_sha256='',mapping_status='',prior_development=''))
    counts=Counter(r['candidate_id'] for r,_,_ in loaded)
    for r,path,h in loaded:
        item=dict(input_file=str(path),input_row=r['input_row'],source_ref=r['source_ref'],vector=r['vector'],candidate_id=r['candidate_id'],status='development_compatible',issue='',artifact_status='',record_sha256='',mapping_status='',prior_development=r['prior_development'])
        try:
            info,_=inspect(r,path.parent)
            item.update(artifact_status=info['artifact_status'],record_sha256=info['record_sha256'],mapping_status=info['compatibility'])
            if counts[r['candidate_id']]>1: raise ValueError('Duplicate source identity')
            load_case(r,path,h)
        except (ValueError,OSError,KeyError,TypeError,ImportError,RuntimeError) as e:
            item.update(status='blocked',issue=str(e))
        rows.append(item)
    def safe(v):
        return "'"+v if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r','\n')) else v
    with (out/'compatibility.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['input_file','input_row','source_ref','vector','candidate_id','status','issue','artifact_status','record_sha256','mapping_status','prior_development']);w.writeheader();w.writerows({k:safe(v) for k,v in r.items()} for r in rows)
    tally=Counter(r['status'] for r in rows); configs,reps=PROFILES[mode]
    result=dict(kind='development_compatibility_audit',suite_version=__version__,mode=mode,status_counts=dict(tally),rows=len(rows),all_development_compatible=bool(rows) and tally['development_compatible']==len(rows),compatible_episodes=tally['development_compatible']*len(configs)*reps,model_calls=0,study_ready=False,limitations=['Current development runner only; not approval for held-out research.','Blocked records are not automatically removed or replaced.','A malformed CSV is reported as a file error and needs correction before its rows can be inspected.'])
    write_json(out/'summary.json',result)
    return result
