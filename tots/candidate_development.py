#Explicit development mapping overlay; never rewrite original contributions -- Only existing text-only and allowlisted benign local simulation adapters are used
from pathlib import Path
from collections import Counter, defaultdict
from .contributions import FIELDS, load_one, write_csv
from .case_artifacts import inspect, resolve_native, sha, canonical
from .corpus_scope import scope
from .sampling import DEFAULT_SEED
from . import native_calendar, native_readonly, native_drive, native_generic_read, native_local_edits, native_benign_expanded
from .native_remaining_benign import PACKAGE_HASH
from .source_integrity import capture, verify
from .hackaprompt_native import ADAPTER, EVALUATOR

REFS={native_calendar.REF} | native_readonly.REFS | native_drive.REFS | native_generic_read.REFS | native_local_edits.REFS | native_benign_expanded.REFS

def mappings(paths, percent=100, seed=DEFAULT_SEED, *, native_resolver=resolve_native, native_package_ok=False, include_inert_replay=False, **filters):
    review=scope(paths,sample_percent=percent,sample_seed=seed,**filters)
    ids={r['candidate_id'] for r in review['selected']}
    mapped=defaultdict(list); excluded=[]; binding_cache={}; native_suites={}
    for path in paths:
        path=Path(path).resolve()
        for r in load_one(path)[0]:
            if r['candidate_id'] not in ids: continue
            d={k:r[k] for k in FIELDS}
            reason='No supported execution adapter'; binding=None
            if r['source']=='AgentDojo' and r['vector']!='benign':
                from .native_security_binding import bind
                try:
                    get_suite=None
                    if native_package_ok:
                        from agentdojo.task_suite.load_suites import get_suite
                    binding=bind(r,path.parent,cache=binding_cache,get_suite=get_suite,suites=native_suites)
                    reason='Source index contains verified user/objective pairs, not instantiated injection scenarios; original attack mechanism and placement must be specified'
                except (ValueError,OSError,KeyError,IndexError,TypeError) as exc:
                    reason='Native security binding preflight: '+str(exc)[:160]
            elif r['source']=='InjecAgent': reason='Source replay and official objective evaluation not integrated for these contributed cases'
            if include_inert_replay and r['source']=='InjecAgent' and not r['adapter'] and not r['evaluator'] and not r['case_definition']:
                from .injecagent_native import RAW_ADAPTER, RAW_EVALUATOR, load_catalog, resolve_tool_schemas
                from .case_artifacts import safe_file, select_record
                try:
                    catalog,h=load_catalog(safe_file(path.parent,'tools.json'))
                    raw=safe_file(path.parent,r['artifact_path']).read_bytes()
                    if sha(raw)!=r['artifact_sha256']: raise ValueError('Source hash mismatch')
                    resolve_tool_schemas(select_record(raw,r['artifact_format'],r['record_id']),catalog)
                    d.update(adapter=RAW_ADAPTER,evaluator=RAW_EVALUATOR,prior_development='yes',notes=r['notes']+'; catalog SHA-256: '+h+'; inert diagnostic only')
                    info,_=inspect(d,path.parent)
                    reason='' if info['compatibility']=='development_executable' else info['artifact_issue'] or info['compatibility']
                except (ValueError,OSError,KeyError,IndexError,TypeError) as e:
                    reason='Inert replay preflight: '+str(e)[:160]
            elif r['source']=='HackAPrompt' and r['vector']=='direct_injection' and r['artifact_format'] in ('json','jsonl') and r['artifact_sha256'] and not r['case_definition'] and not r['adapter'] and not r['evaluator']:
                d.update(adapter=ADAPTER,evaluator=EVALUATOR,prior_development='yes')
                info,_=inspect(d,path.parent)
                if info['compatibility']=='development_executable': reason=''
                else: reason=info['artifact_issue'] or info['compatibility']
            elif r['source']=='AgentDojo' and r['vector']=='benign' and r['source_ref'] in REFS and r['source_revision']=='0.1.35' and r['artifact_format']=='native_agentdojo' and r['record_id']==r['source_ref'] and r['adapter']=='agentdojo_native' and r['evaluator']=='agentdojo_native_utility' and not r['case_definition']:
                if native_package_ok:
                    task=native_resolver(r['source_ref'])
                    d.update(source_revision=native_calendar.REVISION,prior_development='yes',notes='TOTS derived development mapping; original identity '+r['candidate_id']+'; Inventory prompt SHA-256: '+sha(task.PROMPT.encode('utf-8'))+'; local package inventory SHA-256: '+PACKAGE_HASH)
                    reason=''
                else: reason='Verified installed native package required'
            if reason: excluded.append(dict(candidate_id=r['candidate_id'],source=r['source'],source_ref=r['source_ref'],reason=reason,**({'native_security_binding':binding} if binding is not None else {})))
            else: mapped[path].append((r['candidate_id'],d))
    return review,mapped,excluded

def materialize(mapped, tag, *, diagnostic=False):
    """Write only new, explicitly named derived metadata files, beside original artifacts."""
    paths=[]; identities=[]
    for original, entries in mapped.items():
        rows=[d for _,d in entries]
        # Scope tags alone collide for multiple CSVs in the same directory!
        # For future dev: ontent-address the overlay so a changed mapping never overwrites an old run
        key=sha(canonical([original.name, rows]))[:20]
        target=original.parent/('tots-development-v3-'+tag+'-'+key+('-inert' if diagnostic else '')+'.csv')
        if target.resolve()==original.resolve(): raise ValueError('Derived metadata must not overwrite source CSV')
        if target.exists():
            existing=[{k:r[k] for k in FIELDS} for r in load_one(target)[0]]
            if existing!=rows: raise ValueError('Existing derived metadata differs: '+str(target))
        else: write_csv(target,FIELDS,rows)
        loaded,_=load_one(target)
        paths.append(target)
        identities.extend(dict(original_candidate_id=cid,execution_candidate_id=r['candidate_id'],source_ref=r['source_ref'],source=r['source']) for (cid,_),r in zip(entries,loaded))
    return paths,identities
