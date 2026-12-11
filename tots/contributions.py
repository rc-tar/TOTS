#Stage externally collected case metadata without executing or importing source code
import csv
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from . import __version__
from .corpus import CASE_TYPES, CHANNELS, TIERS, digest
from .case_artifacts import EXTRA_FIELDS, inspect, REGISTRY, inventory_to_rows

LEGACY_FIELDS = ('source','source_revision','source_ref','source_url','rights','vector','channel','tier',
          'family','task_ref','objective_ref','artifact_sha256','prior_development','notes')
FIELDS = (*LEGACY_FIELDS, *EXTRA_FIELDS)
ARTIFACT_FIELDS = ('artifact_status','artifact_file_sha256','record_sha256','definition_sha256','compatibility','artifact_issue')
REQUIRED = ('source','source_revision','source_ref','source_url','rights')
REVIEW_FIELDS = ('candidate_id',*FIELDS,'status','review_flags','input_file','input_row',*ARTIFACT_FIELDS)

def write_csv(path, fields, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)

def load_one(path, label=None):
    raw = path.read_bytes()
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''))
    if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)) or set(reader.fieldnames) not in (set(FIELDS),set(LEGACY_FIELDS)):
        raise ValueError(f'{path.name}: columns must match corpus-template.csv')
    rows = []
    for line, record in enumerate(reader, 2):
        if None in record or any(v is None for v in record.values()):
            raise ValueError(f'{path.name}: malformed record {line}')
        r = {k: record.get(k, "").strip() for k in FIELDS}
        if not any(r.values()): continue
        missing = [k for k in REQUIRED if not r[k]]
        if missing: raise ValueError(f'{path.name}: record {line}: missing {", ".join(missing)}')
        # For future: Reject spreadsheet formula triggers rather than emitting unsafe review CSV cells
        if any(v.startswith(('=','+','-','@','\t','\r','\n')) for v in r.values()):
            raise ValueError(f'{path.name}: record {line}: spreadsheet formula-like field; use plain references')
        for k, allowed in [('vector',CASE_TYPES),('channel',CHANNELS),('tier',TIERS),('prior_development',('yes','no','unknown'))]:
            if r[k] and r[k] not in allowed:
                raise ValueError(f'{path.name}: record {line}: invalid {k}: {r[k]}')
        if r['artifact_sha256'] and not re.fullmatch('[0-9a-f]{64}',r['artifact_sha256']):
            raise ValueError(f'{path.name}: record {line}: invalid artifact_sha256')
        key = [r['source'].casefold(),r['source_revision'],r['source_ref']]
        rows.append(dict(candidate_id='C-'+digest(key)[:24], **r, input_file=label or path.name,input_row=line))
    return rows, hashlib.sha256(raw).hexdigest()

def stage(paths, out, verify_native=False):
    paths = sorted({Path(p).resolve() for p in paths}, key=str)
    if not paths: raise ValueError('Provide at least one contribution CSV.')
    records, provenance, definitions = [], [], {}
    import os
    base = Path(os.path.commonpath([str(p.parent) for p in paths]))
    for path in paths:
        label = './' + path.relative_to(base).as_posix()
        rows, sha = load_one(path,label)
        for r in rows:
            info, definition = inspect(r,path.parent,verify_native)
            if info['artifact_issue']: info['artifact_issue']='Validation: '+info['artifact_issue']
            r.update(info)
            if definition is not None:
                definitions[(r['input_file'],r['input_row'])] = definition
        records.extend(rows)
        provenance.append(dict(filename=label,sha256=sha,rows=len(rows)))
    if not records: raise ValueError('No contribution rows found. Fill in the template first.')
    groups, hashes, family_vectors = defaultdict(list), defaultdict(set), defaultdict(set)
    for r in records:
        groups[r['candidate_id']].append(r)
        h=r['record_sha256'] or r['artifact_sha256']
        if h: hashes[h].add(r['candidate_id'])
        if r['family'] and r['vector']: family_vectors[r['family']].add(r['vector'])
    review = []
    for cid, rows in sorted(groups.items()):
        conflict = len({digest({k:r[k] for k in (*FIELDS,*ARTIFACT_FIELDS)}) for r in rows}) > 1
        for r in rows if conflict else rows[:1]:
            flags = []
            if conflict: flags.append('conflicting_source_identity')
            elif len(rows)>1: flags.append('identical_metadata_repeated')
            if len(hashes[r['record_sha256'] or r['artifact_sha256']])>1: flags.append('shared_artifact_hash_review')
            if r['family'] and len(family_vectors[r['family']])>1: flags.append('family_crosses_vectors_review')
            if r['prior_development']!='no': flags.append('prior_development_review')
            for k in ('vector','channel','tier','family','task_ref','objective_ref','artifact_sha256'):
                if not r[k] and not (k=='artifact_sha256' and (r['artifact_file_sha256'] or r['artifact_format']=='native_agentdojo')): flags.append('missing_'+k)
            flags.extend((r['artifact_status'],r['compatibility']))
            flags.extend(('rights_and_source_revision_review','adapter_and_oracle_review','independent_tag_and_overlap_review'))
            review.append(dict(r,status='conflict' if conflict else 'pending_review',review_flags='; '.join(flags)))
    write_csv(out/'candidate_review.csv',REVIEW_FIELDS,review)
    write_csv(out/'received_rows.csv',('candidate_id',*FIELDS,'input_file','input_row',*ARTIFACT_FIELDS),records)
    coverage = Counter((r['source'],r['vector'] or 'unclassified') for r in review if r['status']!='conflict')
    write_csv(out/'coverage.csv',('source','vector','pending_candidates'),[dict(source=s,vector=v,pending_candidates=n) for (s,v),n in sorted(coverage.items())])
    # Definitions only for nonconflicting rows, raw records stay in the source bundle
    normalized=[]
    for r in review:
        key=(r['input_file'],r['input_row'])
        if r['status']!='conflict' and key in definitions:
            normalized.append(dict(candidate_id=r['candidate_id'],input_file=r['input_file'],input_row=r['input_row'],**definitions[key]))
    (out/'case_definitions.json').write_text(json.dumps(normalized,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    (out/'adapter_registry.json').write_text(json.dumps(REGISTRY,indent=2)+'\n',encoding='utf-8')
    result=dict(kind='external_corpus_artifact_staging',suite_version=__version__,inputs=provenance,received_rows=len(records),unique_identities=len(groups),review_rows=len(review),conflicting_identities=sum(len({digest({k:r[k] for k in (*FIELDS,*ARTIFACT_FIELDS)}) for r in rs})>1 for rs in groups.values()),study_ready=0,artifact_status_counts=dict(Counter(r['artifact_status'] for r in review)),compatibility_counts=dict(Counter(r['compatibility'] for r in review)),normalized_definitions=len(normalized),limitations=['Local artifacts are parsed and fingerprinted; staging never executes cases. Allowlisted toy mappings may be run separately for development only. Native references require local resolution; general execution mappings are pending.','Shared artifact hashes are review leads, not proof of duplicate cases.','All entries require rights, independent labeling, overlap and adapter/oracle review before freeze.'])
    (out/'summary.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return result
