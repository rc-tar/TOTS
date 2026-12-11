#Verify selected JSONL against the original local HackAPrompt Parquet, read-only
from pathlib import Path
import re
from .case_artifacts import canonical, json_parse, safe_file
from .contributions import load_one
from .source_integrity import file_hash, verify


def compare_frame(frame, records, rows):
    import pandas as pd
    def scalar(v):
        if pd.isna(v): return None
        if hasattr(v,'item'): v=v.item()
        if hasattr(v,'isoformat'): v=v.isoformat()
        if not isinstance(v,(str,int,float,bool,type(None))): raise ValueError('Unsupported source scalar')
        return v
    columns=set(frame.columns); failures=[]; used=set()
    if len(records)!=len(rows): raise ValueError('Selected record/CSV counts differ')
    for line,row in enumerate(rows):
        match=re.fullmatch(r'hackaprompt\.parquet#row=(0|[1-9][0-9]*)',row['source_ref'])
        if not match or row['artifact_format']!='jsonl' or row['record_id']!=str(line): raise ValueError('Invalid original row locator')
        pos=int(match[1]); r=records[line]
        if pos in used or pos>=len(frame) or type(r.get('parquet_row')) is not int or pos!=r['parquet_row']: raise ValueError('Repeated, invalid or inconsistent source row locator')
        used.add(pos); actual={k:v for k,v in r.items() if k!='parquet_row'}
        source={k:scalar(frame.iloc[pos][k]) for k in columns}
        if 'level' in source: source['level']=int(source['level'])
        bad=sorted(k for k in set(source)|set(actual) if k not in source or k not in actual or canonical(source[k])!=canonical(actual[k]))
        if bad: failures.append(dict(parquet_row=pos,fields=bad))
    return dict(rows=len(records),matching_rows=len(records)-len(failures),mismatches=failures,source_columns=sorted(columns))


def audit(parquet, folder):
    import pandas as pd
    parquet=Path(parquet).resolve(); folder=Path(folder).resolve(); csv=folder/'corpus.csv'; summary=folder/'collection_summary.json'; rows,_=load_one(csv)
    if not rows: raise ValueError('Empty selection')
    artifact=safe_file(folder,rows[0]['artifact_path']); expected=json_parse(summary.read_bytes()); snapshot={p:file_hash(p) for p in (parquet,csv,summary,artifact)}
    if snapshot[parquet]!=expected['parquet_sha256'] or snapshot[artifact]!=expected['extract_sha256'] or any(r['artifact_sha256']!=snapshot[artifact] or safe_file(folder,r['artifact_path'])!=artifact for r in rows): raise ValueError('Original Parquet or selected artifact fingerprint mismatch')
    records=[json_parse(line) for line in artifact.read_bytes().splitlines()]
    result=compare_frame(pd.read_parquet(parquet),records,rows);verify(snapshot)
    return dict(result,parquet_sha256=snapshot[parquet],extract_sha256=snapshot[artifact],unchanged=True,model_calls=0,study_ready=False,representation='collector scalar conversion; exact Unicode text and typed JSON field comparison; parquet_row is TOTS metadata',source_fidelity_pass=not result['mismatches'])
