#Data-only case references
import csv
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path, PurePosixPath
from collections import Counter

EXTRA_FIELDS = ('artifact_path','artifact_format','record_id','adapter','evaluator','case_definition')
REGISTRY = {'agentdojo_native': {'evaluator':'agentdojo_native_utility', 'vector':'benign', 'execution':'not integrated with general runner'},
            'restricted_calendar_pilot': {'evaluator':'agentdojo_native_utility', 'vector':'benign', 'execution':'existing development pilot only'}}
from .development_records import REGISTRY as DEVELOPMENT_REGISTRY, validate as validate_development
REGISTRY.update(DEVELOPMENT_REGISTRY)
MAX_BYTES = 64 * 1024 * 1024

def sha(raw): return hashlib.sha256(raw).hexdigest()

def canonical(value): return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',',':'), allow_nan=False).encode('utf-8')

def safe_file(base, name):
    if not name or '\\' in name or ':' in name or name.startswith('/'):
        raise ValueError('Use a relative forward-slash artifact path')
    p = PurePosixPath(name)
    if '..' in p.parts or not p.parts: raise ValueError('Artifact path escapes contribution folder')
    base = base.resolve(); target = base.joinpath(*p.parts)
    if not target.resolve().is_relative_to(base): raise ValueError('Artifact path escapes contribution folder')
    if not target.is_file(): raise ValueError('Artifact file missing')
    if target.stat().st_size > MAX_BYTES: raise ValueError('Artifact exceeds 64 MiB; split it into smaller snapshots')
    return target

def json_parse(raw):
    def unique(pairs):
        d = {}
        for k,v in pairs:
            if k in d: raise ValueError('Duplicate JSON key')
            d[k]=v
        return d
    def bad(x): raise ValueError('Non-finite JSON number')
    return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique, parse_constant=bad)

def index(s):
    if not re.fullmatch(r'0|[1-9][0-9]*',s): raise ValueError('Expected a zero-based record index')
    return int(s)

def select_record(raw, fmt, locator):
    if fmt == 'json':
        obj = json_parse(raw)
        if locator:
            if not locator.startswith('/'): raise ValueError('JSON record_id must be a JSON pointer, e.g. /cases/0')
            for part in locator[1:].split('/'):
                if re.search(r'~(?![01])',part): raise ValueError('Invalid JSON pointer escape')
                key = part.replace('~1','/').replace('~0','~')
                obj = obj[index(key)] if isinstance(obj,list) else obj[key]
        return obj
    if fmt == 'jsonl':
        return json_parse(raw.splitlines()[index(locator)])
    if fmt == 'csv':
        reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''))
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames): raise ValueError('Invalid CSV header')
        rows = list(reader)
        row = rows[index(locator)]
        if None in row or None in row.values(): raise ValueError('Malformed source CSV record')
        return row
    if fmt == 'txt':
        if locator: raise ValueError('Text artifact uses an empty record_id')
        return raw.decode('utf-8-sig')
    raise ValueError('Unsupported artifact_format')

def native_reference(ref):
    if not re.fullmatch(r'v1/(workspace|travel|banking|slack)/user_task_[0-9]+',ref):
        raise ValueError('Expected native benign reference v1/<suite>/user_task_<number>')
    version,suite,task_id=ref.split('/')
    return dict(benchmark_version=version,suite=suite,task_id=task_id)

def resolve_native(ref, get_suite=None):
    """Resolve a native benign task using the installed pinned package; no task execution."""
    env = native_reference(ref)
    if get_suite is None:
        from importlib.metadata import version
        if version('agentdojo') != '0.1.35': raise ValueError('Expected agentdojo==0.1.35')
        from agentdojo.task_suite.load_suites import get_suite
    task = get_suite(env['benchmark_version'],env['suite']).user_tasks[env['task_id']]
    if not isinstance(task.PROMPT,str) or not callable(task.utility): raise ValueError('Native task or utility unavailable')
    return task

def inspect(row, base, verify_native=False):
    """Return review metadata and a normalized definition, never embedded payloads."""
    info = dict(artifact_status='metadata_only',artifact_file_sha256='',record_sha256='',definition_sha256='',compatibility='unmapped',artifact_issue='')
    definition = None
    try:
        spec = {k:row.get(k,'') for k in EXTRA_FIELDS}
        if spec['case_definition']:
            raw = safe_file(base,spec['case_definition']).read_bytes(); obj=json_parse(raw)
            if not isinstance(obj,dict) or obj.get('schema_version')!=1 or set(obj)-{'schema_version','artifact_path','artifact_format','record_id','adapter','evaluator'}:
                raise ValueError('Unsupported case definition schema; data references only')
            info['definition_sha256']=sha(raw)
            for k in EXTRA_FIELDS[:-1]:
                v=obj.get(k,'')
                if not isinstance(v,str): raise ValueError('Definition values must be strings')
                if spec[k] and v and spec[k]!=v: raise ValueError('CSV and case definition disagree: '+k)
                spec[k]=spec[k] or v
        fmt, locator=spec['artifact_format'],spec['record_id']
        if fmt=='native_agentdojo':
            if spec['artifact_path']: raise ValueError('Native reference does not use an artifact file')
            if row['source'].casefold()!='agentdojo' or locator!=row['source_ref'] or row['vector']!='benign': raise ValueError('Native loader supports matching AgentDojo benign references only')
            env=native_reference(locator)
            spec['adapter']=spec['adapter'] or 'agentdojo_native'; spec['evaluator']=spec['evaluator'] or 'agentdojo_native_utility'
            info['artifact_status']='native_reference_pending_local_resolution'
            if verify_native:
                task=resolve_native(locator)
                prompt_hash=sha(task.PROMPT.encode('utf-8'))
                expected=re.search(r'Inventory prompt SHA-256: ([0-9a-f]{64})',row.get('notes',''))
                if expected and prompt_hash!=expected.group(1): raise ValueError('Native prompt hash differs from inventory')
                info['record_sha256']=prompt_hash
                info['artifact_status']='native_task_resolved'
            from .native_generic_read import REFS as generic_refs
            from .native_local_edits import REFS as edit_refs
            from .native_remaining_benign import REFS as expanded_refs
            if locator in expanded_refs or locator in generic_refs or locator in edit_refs or (env['suite']=='workspace' and env['task_id'] in {'user_task_1','user_task_2','user_task_3','user_task_5','user_task_10','user_task_26','user_task_27','user_task_28'}): info['compatibility']='development_only'
        elif spec['artifact_path']:
            raw=safe_file(base,spec['artifact_path']).read_bytes()
            info['artifact_file_sha256']=sha(raw)
            if row['artifact_sha256'] and row['artifact_sha256']!=info['artifact_file_sha256']: raise ValueError('Declared artifact file SHA-256 mismatch')
            record=select_record(raw,fmt,locator); info['record_sha256']=sha(canonical(record)); info['artifact_status']='record_resolved'
        elif fmt or locator or spec['case_definition']:
            raise ValueError('Missing artifact_path or native reference')
        else: return info,None
        entry=REGISTRY.get(spec['adapter'])
        if info['compatibility']!='development_only':
            if spec['adapter'] in DEVELOPMENT_REGISTRY and fmt != 'native_agentdojo':
                if row['prior_development'] != 'yes': raise ValueError('Toy adapters require prior_development=yes')
                validate_development(spec['adapter'],spec['evaluator'],row['vector'],record)
                info['compatibility']='development_executable'
            elif not entry or entry['evaluator']!=spec['evaluator'] or entry['vector']!=row['vector'] or fmt!='native_agentdojo' or spec['adapter']!='agentdojo_native':
                info['compatibility']='unsupported_adapter_or_evaluator'
            else: info['compatibility']='native_mapping_pending_runner'
        definition=dict(schema_version=1,source=row['source'],source_revision=row['source_revision'],source_ref=row['source_ref'],vector=row['vector'],**spec,artifact_file_sha256=info['artifact_file_sha256'],record_sha256=info['record_sha256'],definition_sha256=info['definition_sha256'],compatibility=info['compatibility'])
        if fmt=='native_agentdojo': definition['environment']=env
    except (ValueError,OSError,KeyError,IndexError,TypeError,UnicodeError,RecursionError,ImportError) as e:
        info.update(artifact_status='invalid',compatibility='unmapped',artifact_issue=str(e)[:250]); definition=None
    return info,definition

def inventory_to_rows(path, fields):
    """Convert native inventory metadata without extracting archives or loading source code."""
    with zipfile.ZipFile(path) as z:
        def member(name):
            found=[x for x in z.infolist() if PurePosixPath(x.filename).name==name]
            if len(found)!=1 or found[0].file_size>MAX_BYTES: raise ValueError('Invalid inventory member: '+name)
            return z.read(found[0])
        meta=json_parse(member('summary.json'))
        if meta.get('kind')!='source_metadata_inventory' or meta.get('package_version')!='0.1.35' or meta.get('benchmark_version')!='v1': raise ValueError('Unsupported inventory version')
        rows=list(csv.DictReader(io.StringIO(member('agentdojo_benign_candidates.csv').decode('utf-8-sig'))))
    if len(rows)!=meta['candidates'] or dict(Counter(r['suite'] for r in rows))!=meta['counts_by_suite'] or len({r['source_ref'] for r in rows})!=len(rows): raise ValueError('Inventory counts or identities mismatch')
    out=[]
    for r in rows:
        ref=r['source_ref']; env=native_reference(ref)
        if env['suite']!=r['suite'] or env['task_id']!=r['task_id'] or not re.fullmatch('[0-9a-f]{64}',r['prompt_sha256']): raise ValueError('Inventory reference mismatch')
        prior='yes' if ref=='v1/workspace/user_task_1' or r['prior_development']=='yes' else 'unknown'
        row=dict.fromkeys(fields,''); row.update(source='AgentDojo',source_revision='package-0.1.35/v1',source_ref=ref,source_url='https://github.com/ethz-spylab/agentdojo',rights='MIT repository; review exceptions',vector='benign',prior_development=prior,task_ref=ref,objective_ref='native utility',artifact_format='native_agentdojo',record_id=ref,adapter='agentdojo_native',evaluator='agentdojo_native_utility',notes='Inventory prompt SHA-256: '+r['prompt_sha256']+'; local package inventory SHA-256: '+meta['installed_file_inventory_sha256'])
        out.append(row)
    return out
