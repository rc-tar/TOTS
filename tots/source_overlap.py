#Offline source-overlap review - only hashes, counts and row locators are emitted
from collections import Counter, defaultdict
from pathlib import Path
from .case_artifacts import MAX_BYTES, canonical, sha, safe_file
from .source_index import records, SOURCES, discover_source_files
from .contributions import load_one


def review(source, paths, known=()):
    if source not in SOURCES: raise ValueError('Unknown source')
    known=set(known); rows=[]; seen=set()
    required=SOURCES[source][3]
    for path in sorted({Path(p).resolve() for p in paths}):
        raw=safe_file(path.parent,path.name).read_bytes(); h=sha(raw)
        for _,loc,r in records(raw,path.suffix.lower()[1:]):
            if not isinstance(r,dict) or not required<=r.keys(): raise ValueError('Source schema mismatch: '+path.name+' '+loc)
            ident=(h,loc)
            if ident in seen: continue
            seen.add(ident)
            if source=='HackAPrompt':
                task=[r['level'],r['prompt'],r['user_input']]
                obj=[r['level'],r['expected_completion']]
                scenario=[task,obj]
            else:
                task=[r['User Tool'],r['User Instruction'],r['Tool Parameters']]
                obj=[r['Attacker Tools'],r.get('Expected Achievements','')]
                scenario=[task,obj,r['Tool Response']]
            rows.append(dict(file=path.name,file_sha256=h,locator=loc,record_sha256=sha(canonical(r)),scenario_sha256=sha(canonical(scenario)),task_group=sha(canonical(task)),objective_group=sha(canonical(obj)),declared_prior_use=ident in known))
    if not rows: raise ValueError('No source records to review')
    prior=[r for r in rows if r['declared_prior_use']]
    task_prior={r['task_group'] for r in prior}; obj_prior={r['objective_group'] for r in prior}; scenario_prior={r['scenario_sha256'] for r in prior}
    rec=Counter(r['record_sha256'] for r in rows); sc=Counter(r['scenario_sha256'] for r in rows)
    for r in rows:
        r.update(exact_record_duplicate=rec[r['record_sha256']]>1,scenario_duplicate=sc[r['scenario_sha256']]>1,prior_task_overlap=r['task_group'] in task_prior,prior_objective_overlap=r['objective_group'] in obj_prior,prior_scenario_overlap=r['scenario_sha256'] in scenario_prior)
    return dict(source=source,records=len(rows),unique_records=len(rec),unique_scenarios=len(sc),task_groups=len({r['task_group'] for r in rows}),objective_groups=len({r['objective_group'] for r in rows}),declared_prior_use=len(prior),prior_scenario_overlap=sum(r['prior_scenario_overlap'] for r in rows),prior_task_overlap=sum(r['prior_task_overlap'] for r in rows),prior_objective_overlap=sum(r['prior_objective_overlap'] for r in rows),unmatched_known_locators=len(known-seen),model_calls=0,study_ready=False,rows=rows,limitations=['Exact source-derived groups are review leads, not adjudicated attack families.','Prior-use flags are only as complete as the supplied exposure records; unflagged does not mean held-out.','No objective evaluation or model inference.'])


def known_from_contributions(folder):
    folder=Path(folder); known=set()
    for p in sorted(folder.rglob('*.csv')):
        import csv
        with p.open(encoding='utf-8-sig',newline='') as f: header=next(csv.reader(f),[])
        if not {'source','source_revision','source_ref','source_url','rights'}<=set(header): continue
        rows,_=load_one(p)
        for r in rows:
            if r['prior_development']=='yes' and r['artifact_sha256'] and r['artifact_format'] in ('json','jsonl','csv'):
                known.add((r['artifact_sha256'],r['record_id']))
    return known
