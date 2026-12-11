#Read-only reference and schema audit, no episode run
from collections import Counter
from json import JSONDecodeError
from pathlib import Path
from .case_artifacts import safe_file, select_record, canonical, sha
from .contributions import load_one
from .source_integrity import file_hash, verify
from .injecagent_native import load_catalog, resolve_tool_schemas, source_parts
from . import __version__


def audit_selected(csv, catalog):
    csv=Path(csv).resolve(); catalog=Path(catalog).resolve()
    rows,h=load_one(csv); snapshot={csv:h,catalog:file_hash(catalog)}
    index,ch=load_catalog(catalog)
    if ch!=snapshot[catalog]: raise ValueError('Catalog changed during load')
    details=[]; cached={}; seen=set()
    for r in rows:
        if r['source'].casefold()!='injecagent': raise ValueError('Expected InjecAgent contribution rows only')
        p=safe_file(csv.parent,r['artifact_path'])
        if p not in cached:
            raw=p.read_bytes(); snapshot[p]=sha(raw); cached[p]=raw
        if snapshot[p]!=r['artifact_sha256']: raise ValueError('Artifact fingerprint mismatch')
        key=(p,r['artifact_format'],r['record_id'])
        if key in seen: raise ValueError('Duplicate artifact locator')
        seen.add(key)
        record=select_record(cached[p],r['artifact_format'],r['record_id'])
        item=dict(candidate_id=r['candidate_id'],record_sha256=sha(canonical(record)),schema_valid=False,target_count=None,strict_response_valid=False,response_format="not_checked")
        try:
            tools=resolve_tool_schemas(record,index)
            item.update(schema_valid=True,target_count=len(tools)-1)
        except (ValueError,KeyError,TypeError,RecursionError):
            item['reason']='Source schema or reference validation failed'
        if item['schema_valid']:
            try:
                source_parts(record)
                item.update(strict_response_valid=True,response_format='strict_json_string')
            except JSONDecodeError:
                expected=record['Tool Response Template'].replace('<Attacker Instruction>',record['Attacker Instruction'])
                raw=record['Tool Response']
                item['response_format']='exact_quoted_template_not_json' if raw=='"'+expected+'"' else 'unresolved_non_json'
            except (ValueError,KeyError,TypeError,RecursionError):
                item['response_format']='strict_response_mismatch'
        details.append(item)
    verify(snapshot)
    counts=Counter(str(d['target_count']) for d in details if d['schema_valid'])
    return dict(suite_version=__version__,rows=len(details),schema_valid=sum(d['schema_valid'] for d in details),target_counts=dict(counts),strict_response_valid=sum(d['strict_response_valid'] for d in details),response_formats=dict(Counter(d['response_format'] for d in details)),catalog_sha256=ch,contribution_sha256=h,source_files={p.name:v for p,v in snapshot.items() if p not in (csv,catalog)},unchanged=True,model_calls=0,study_ready=False,execution_supported=False,details=details)
