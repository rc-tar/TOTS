#Read-only overlap review of explicitly selected candidates and prior imported run archives
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
import zipfile
from .case_artifacts import sha, canonical, safe_file, select_record, json_parse, MAX_BYTES
from .contributions import load_one
from .corpus import digest
from . import __version__


def keys(source, ref, record):
    source = source.casefold()
    if source == 'agentdojo':
        parts = ref.split('/')
        if len(parts) in (3,4) and parts[0]=='v1' and parts[2].startswith('user_task_'):
            return {'identity': digest([source, ref]), 'task': digest([source, '/'.join(parts[:3])])}
    if not isinstance(record, dict): return {}
    if source == 'hackaprompt':
        # The collector's locator is TOTS metadata, not an original field
        data = {k:v for k,v in record.items() if k != 'parquet_row'}
        return {'record':sha(canonical(data)), 'scenario':digest([data[k] for k in ('level','prompt','user_input','expected_completion')]), 'task':digest([data['level']])}
    if source == 'injecagent':
        return {'record':sha(canonical(record)), 'scenario':digest([record[k] for k in ('User Tool','User Instruction','Tool Parameters','Attacker Tools','Tool Response')]), 'task':digest([record[k] for k in ('User Tool','User Instruction','Tool Parameters')])}
    return {}


def review(corpora, archives):
    corpora = [Path(p).resolve() for p in corpora]; archives=[Path(p).resolve() for p in archives]
    if not corpora or not archives: raise ValueError('Explicit candidate CSVs and run ZIPs are required')
    if len(set(corpora)) != len(corpora): raise ValueError('Repeated corpus path')
    seen_archives=set(); evidence=defaultdict(set); inputs=[]; tracked={}; used=0; ignored=0
    def read(p):
        raw=p.read_bytes(); h=sha(raw)
        if p in tracked and tracked[p]!=h: raise ValueError('Input changed during review')
        tracked[p]=h; return raw
    for p in archives:
        raw=read(p); h=sha(raw)
        if h in seen_archives: continue
        seen_archives.add(h)
        import io
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            members=[n for n in z.infolist() if PurePosixPath(n.filename).name=='summary.json']
            if len(members)!=1 or members[0].file_size>MAX_BYTES: raise ValueError('Invalid run summary: '+p.name)
            s=json_parse(z.read(members[0]))
        if s.get('kind')!='imported_development_only':
            ignored+=1; inputs.append(dict(file=p.name,sha256=h,status='unsupported_run_kind')); continue
        cases=s['cases']; trials=s['trials']; active={t['case'] for t in trials if t.get('model_calls',0)>0}
        count=0
        for c in cases:
            if c['case'] not in active: continue
            source=c['source'].casefold(); ref=c['source_ref']; record=c.get('record')
            if source not in ('agentdojo','hackaprompt','injecagent'): continue
            if source=='agentdojo' and c['source_revision'] not in ('0.1.35','package-0.1.35/v1'): continue
            if source!='agentdojo' and c.get('record_sha256')!=sha(canonical(record)): raise ValueError('Run record hash mismatch: '+p.name)
            for kind,key in keys(source,ref,record).items(): evidence[(source,kind,key)].add(h)
            count+=1
        used+=1; inputs.append(dict(file=p.name,sha256=h,status='reviewed',executed_source_cases=count))
    if not used: raise ValueError('No supported imported development run summaries')
    rows=[]; seen=set(); cache={}; corpus_inputs=[]
    for p in corpora:
        read(p); rr,h=load_one(p)
        if h!=tracked[p]: raise ValueError('Corpus changed during load')
        corpus_inputs.append(dict(file=p.parent.name+'/'+p.name,sha256=h,rows=len(rr)))
        for r in rr:
            cid=r['candidate_id']; source=r['source'].casefold(); ref=r['source_ref']
            if cid in seen: raise ValueError('Duplicate candidate identity: '+cid)
            seen.add(cid); record=None
            if r['artifact_path']:
                path=safe_file(p.parent,r['artifact_path'])
                if path not in cache: cache[path]=read(path)
                raw=cache[path]
                if r['artifact_sha256']!=tracked[path]: raise ValueError('Artifact hash mismatch: '+path.name)
                if source!='agentdojo': record=select_record(raw,r['artifact_format'],r['record_id'])
            matches={k:sorted(evidence.get((source,k,v),())) for k,v in keys(source,ref,record).items()}
            exact=bool(matches.get('identity') or matches.get('record') or matches.get('scenario'))
            related=bool(matches.get('task'))
            status='direct_overlap' if exact or r['prior_development']=='yes' else 'related_task_review' if related else 'no_match_in_supplied_runs'
            rows.append(dict(candidate_id=cid,source=r['source'],source_ref=ref,vector=r['vector'],declared_prior_development=r['prior_development'],status=status,matches=matches,held_out_approved=False))
    for p,h in tracked.items():
        if sha(p.read_bytes())!=h: raise ValueError('Input changed during review: '+p.name)
    body=dict(kind='candidate_exposure_review',suite_version=__version__,model_calls=0,study_ready=False,held_out_approved=0,source_files_unchanged=True,inputs=corpus_inputs,run_inputs=inputs,reviewed_archives=used,unsupported_archives=ignored,counts=dict(Counter(r['status'] for r in rows)),counts_by_source={s:dict(Counter(r['status'] for r in rows if r['source']==s)) for s in sorted({r['source'] for r in rows})},rows=rows,limitations=['Only supplied imported development summaries with positive model-call counts are considered; older standalone runs, offline reference audits and unlogged human exposure are not covered.','Exact scenario matches and declared prior use flag exclusion review; task matches are conservative leads, not proof of identical cases.','Native identities are matched within pinned v1/0.1.35 references. HackAPrompt task matches mean same level. InjecAgent task matches mean identical recorded user task fields.','No-match is not held-out approval. Original contribution labels and source files are unchanged.'])
    return dict(body,review_sha256=digest(body))
