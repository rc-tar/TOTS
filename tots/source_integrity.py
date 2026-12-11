#Read-only fingerprints of contribution inputs, with fail-closed run verification
from pathlib import Path
import hashlib
from .case_artifacts import safe_file, json_parse
from .contributions import load_one
from .dimension_filters import normalize, matches


def file_hash(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()


def capture(paths,include=None,exclude=None,native_package=False, *, include_channels=None, exclude_channels=None, include_tiers=None, exclude_tiers=None):
    #Capture selected source files plus metadata, referenced sidecars and catalogs
    filters=normalize(include_channels,exclude_channels,include_tiers,exclude_tiers)
    result={}; needs_native=False
    def add(p,expected=None):
        p=Path(p).resolve(); h=result[p] if p in result else file_hash(p)
        if expected and h!=expected: raise ValueError('Source integrity mismatch: '+str(p))
        if p in result and result[p]!=h: raise ValueError('Source changed during snapshot: '+str(p))
        result[p]=h
    for path in paths:
        path=Path(path).resolve(); rows,h=load_one(path);add(path,h)
        for r in rows:
            if r['vector'] in (exclude or ()) or (include and r['vector'] not in include): continue
            if not matches(r,filters): continue
            spec=r.copy()
            if r['case_definition']:
                d=safe_file(path.parent,r['case_definition']); add(d)
                obj=json_parse(d.read_bytes())
                for key in ('artifact_path','adapter','artifact_format'):
                    spec[key]=spec[key] or obj.get(key,'')
            needs_native |= spec['artifact_format']=='native_agentdojo'
            if spec['artifact_path']:
                add(safe_file(path.parent,spec['artifact_path']),r['artifact_sha256'])
            if spec['adapter'] in ('injecagent_replay_dev','injecagent_raw_inert_dev'): add(safe_file(path.parent,'tools.json'))
    if native_package and needs_native:
        from importlib.metadata import distribution
        from .source_inventory import package_files
        dist=distribution('agentdojo')
        for item in package_files(dist): add(Path(dist.locate_file(item['path'])),item['sha256'])
    return result


def differences(snapshot):
    changed=[]
    for p,h in snapshot.items():
        try: actual=file_hash(p)
        except OSError: actual=None
        if actual!=h: changed.append(dict(path=str(p),before=h,after=actual))
    return changed


def verify(snapshot):
    changed=differences(snapshot)
    if changed: raise ValueError('Source integrity changed: '+', '.join(x['path'] for x in changed))
