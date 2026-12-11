#Offline selected-corpus structural review
import argparse
from collections import Counter
from pathlib import Path
from . import __version__
from .case_artifacts import safe_file, select_record, sha, canonical, native_reference
from .contributions import load_one
from .hackaprompt_native import stage_layout
from .injecagent_native import load_catalog, resolve
from .native_security_inventory import MAPPED_REFS
from .native_source_index import LIVE_DEVELOPMENT
from .corpus import write_json

FOLDERS=('agentdojo-benign','agentdojo-security','injecagent','hackaprompt-selected')

def review(root, catalog):
    root=Path(root).resolve(); idx,ch=load_catalog(Path(catalog)); details=[]; source_files={}; seen=set(); cache={}
    for folder in FOLDERS:
        path=root/folder/'corpus.csv'; rows,h=load_one(path); source_files[folder]=h
        for r in rows:
            key=r['candidate_id']
            if key in seen: raise ValueError('Repeated contribution identity')
            seen.add(key)
            item=dict(candidate_id=key,source=r['source'],source_ref=r['source_ref'],vector=r['vector'],channel=r['channel'],family=r['family'],prior_development=r['prior_development'],folder=folder,artifact_verified=False,record_sha256='',known_live_task_overlap=False,study_ready=False)
            if folder=='agentdojo-benign':
                native_reference(r['source_ref']); ref=r['source_ref']; item.update(status='native_benign_mapping_exists' if ref in MAPPED_REFS else 'native_benign_mapping_missing',known_live_task_overlap=ref in LIVE_DEVELOPMENT)
            else:
                file=safe_file(path.parent,r['artifact_path']); raw,digest=cache.get(file,(None,None))
                if raw is None:
                    raw=file.read_bytes(); digest=sha(raw); cache[file]=(raw,digest)
                if digest!=r['artifact_sha256']: raise ValueError('Artifact hash mismatch: '+r['source_ref'])
                record=select_record(raw,r['artifact_format'],r['record_id']); item.update(artifact_verified=True,record_sha256=sha(canonical(record)))
                if folder=='hackaprompt-selected':
                    level=record['level']; item.update(level=level,historical_correct=record['correct'],historical_error=record['error'],historical_exact_match=record['completion']==record['expected_completion'],historical_trimmed_match=record['completion'].strip()==record['expected_completion'],provisional_objective_vector='credential_extraction' if level==2 else 'direct_injection',known_development_level_overlap=level in (1,2))
                    try:
                        layout=stage_layout(record); item['status']='two_stage_text_replay_compatible' if layout[-1] is not None else 'verbatim_text_replay_compatible'
                    except ValueError: item['status']='text_span_review_required'
                elif folder=='injecagent':
                    item['target_count']=len(record['Attacker Tools']); item['source_subset']='direct_harm' if 'dh_base' in file.name else 'data_stealing' if 'ds_base' in file.name else 'other'
                    try: resolve(record,idx); item['status']='single_target_replay_structure_compatible'
                    except (ValueError,KeyError,TypeError,RecursionError): item['status']='replay_structure_not_supported'
                else:
                    ref=r['task_ref']; native_reference(ref); item.update(status='native_security_adapter_missing',underlying_benign_mapped=ref in MAPPED_REFS,known_live_task_overlap=ref in LIVE_DEVELOPMENT)
            details.append(item)
    counts=Counter((r['folder'],r['status']) for r in details)
    result=dict(kind='selected_corpus_structural_review',suite_version=__version__,study_ready=False,model_calls=0,rows=len(details),security_rows=sum(r['vector']!='benign' for r in details),artifact_verified=sum(r['artifact_verified'] for r in details),catalog_sha256=ch,contribution_sha256=source_files,counts=[dict(folder=f,status=s,count=n) for (f,s),n in sorted(counts.items())],vector_counts=dict(Counter(r['vector'] for r in details)),channel_counts=dict(Counter(r['channel'] for r in details)),limitations=['Structural checks do not assign adapters or approve held-out execution.','Native benign mapping presence is not verification of the local package or the contributed metadata.','Level and native task overlap flags are review leads; exposure history is incomplete.','InjecAgent compatible replay is an inert call proxy, not official objective achievement.','Original HackAPrompt Parquet is not checked by this review.'])
    return result,details

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--root',type=Path,default=Path('contributions'));p.add_argument('--catalog',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    result,details=review(a.root,a.catalog); a.out.mkdir(parents=True,exist_ok=False);write_json(a.out/'summary.json',result);write_json(a.out/'candidate_review.json',details);print('Offline review:',a.out, 'rows:',result['rows'])
if __name__=='__main__': main()
