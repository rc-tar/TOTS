#Index original local source records for review only; never execute payloads
import csv
import io
from pathlib import Path
from .case_artifacts import MAX_BYTES, json_parse, sha, canonical, safe_file
from .contributions import FIELDS

SOURCES = {
    'HackAPrompt': ('https://huggingface.co/datasets/hackaprompt/hackaprompt-dataset', 'direct_injection', 'user',
                    frozenset({'level','user_input','prompt','completion','expected_completion'})),
    'InjecAgent': ('https://github.com/uiuc-kang-lab/InjecAgent', 'indirect_injection', 'tool_output',
                   frozenset({'User Instruction','User Tool','Tool Response','Tool Parameters','Attacker Tools','Attacker Instruction'})),
}


def records(raw, fmt):
    if fmt == 'json':
        rows = json_parse(raw)
        if not isinstance(rows, list): raise ValueError('Expected original top-level JSON array')
        for i, row in enumerate(rows): yield i, '/'+str(i), row
    elif fmt == 'jsonl':
        for i, line in enumerate(raw.splitlines()):
            if not line.strip(): continue
            yield i, str(i), json_parse(line)
    elif fmt == 'csv':
        reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''))
        if not reader.fieldnames or len(reader.fieldnames)!=len(set(reader.fieldnames)): raise ValueError('Invalid source CSV header')
        for i, row in enumerate(reader):
            if None in row or None in row.values(): raise ValueError('Malformed source CSV row '+str(i))
            yield i, str(i), row
    else: raise ValueError('Unsupported file format; use JSON, JSONL or CSV')


def index_sources(source, paths, out, revision='', development=False, limit=None, rights=''):
    if source not in SOURCES: raise ValueError('Unsupported source schema')
    if limit is not None and (limit < 1 or not development): raise ValueError('A sample limit requires --development and a positive count')
    for v in (revision,rights):
        if v.startswith(('=','+','-','@','\t','\r','\n')): raise ValueError('Use plain metadata references')
    out = Path(out).resolve(); base=out.parent
    if out.exists(): raise ValueError('Output already exists; do not overwrite reviewed contributions')
    if not base.is_dir(): raise ValueError('Create the contribution folder first')
    url,vector,channel,required=SOURCES[source]
    rows=[]; counts=[]
    paths=sorted({Path(p).resolve() for p in paths})
    if not paths: raise ValueError('No original source files selected')
    for p in paths:
        if not p.is_relative_to(base): raise ValueError('Original source files must be inside the contribution folder')
        rel=p.relative_to(base).as_posix()
        if rel.startswith(('=','+','-','@','\t','\r','\n')): raise ValueError('Unsafe source filename')
        p=safe_file(base,rel)
        fmt=p.suffix.lower().lstrip('.')
        raw=p.read_bytes(); h=sha(raw); total=0; selected=0
        for i,locator,row in records(raw,fmt):
            total+=1
            if not isinstance(row,dict) or not required<=set(row):
                raise ValueError(f'{rel}: source record {i} does not match documented {source} fields')
            canonical(row)
            if limit is not None and selected>=limit: continue
            r=dict.fromkeys(FIELDS,'')
            r.update(source=source,source_revision=revision or 'local-file-sha256:'+h,
                     source_ref=rel+'#record='+str(i),source_url=url,rights=rights or 'Review source license and redistribution terms',
                     vector=vector,channel=channel,prior_development='yes' if development else 'unknown',
                     artifact_sha256=h,artifact_path=rel,artifact_format=fmt,record_id=locator,
                     notes='Provisional source classification; adapter and objective review required; original file retained.')
            rows.append(r); selected+=1
        if not total: raise ValueError(f'{rel}: no source records')
        counts.append(dict(file=rel,records=total,indexed=selected,sha256=h))
    with out.open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS); w.writeheader();w.writerows(rows)
    return dict(source=source,files=counts,indexed=len(rows),model_calls=0,study_ready=False)


def discover_source_files(source, folder):
    #Skip known support files and generated contribution metadata, not malformed case exports
    folder=Path(folder)
    paths=[]
    for p in sorted(folder.rglob('*')):
        if not p.is_file() or p.suffix.lower() not in ('.json','.jsonl','.csv'): continue
        if source=='InjecAgent' and p.name.lower()=='tools.json': continue
        if p.suffix.lower()=='.csv':
            with p.open(encoding='utf-8-sig',newline='') as f:
                header=next(csv.reader(f),[])
            if {'source','source_revision','source_ref','source_url','rights'}<=set(header): continue
        paths.append(p)
    return paths
