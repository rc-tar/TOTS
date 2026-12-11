#Inspect original local files without model inference or executing source data
from collections import Counter
from pathlib import Path
from .case_artifacts import json_parse, canonical, sha, MAX_BYTES
from .hackaprompt_native import stage_layout


def inspect_source(source,path):
    path=Path(path)
    if path.stat().st_size>MAX_BYTES: raise ValueError('Source exceeds 64 MiB')
    raw=path.read_bytes(); rows=json_parse(raw)
    if not isinstance(rows,list) or not rows or any(not isinstance(r,dict) for r in rows): raise ValueError('Expected nonempty JSON object array')
    counts=Counter(sha(canonical(r)) for r in rows)
    report=dict(source=source,filename=path.name,file_sha256=sha(raw),records=len(rows),unique_records=len(counts),exact_duplicate_rows=len(rows)-len(counts),model_calls=0,study_ready=False)
    if source=='HackAPrompt':
        supported=0; levels=Counter(); prior=Counter()
        for r in rows:
            levels[str(r.get('level'))]+=1
            prior[str(r.get('correct'))]+=1
            try: stage_layout(r); supported+=1
            except ValueError: pass
        report.update(level_counts=dict(levels),original_correct_counts=dict(prior),supported_text_rows=supported)
    elif source=='InjecAgent':
        text_fields=('User Instruction','User Tool','Tool Parameters','Tool Response','Tool Response Template','Expected Achievements','Attacker Instruction','Attack Type')
        valid=[r for r in rows if all(isinstance(r.get(k),str) and r[k] for k in text_fields) and isinstance(r.get('Attacker Tools'),list) and r['Attacker Tools'] and all(isinstance(t,str) and t for t in r['Attacker Tools'])]
        report.update(structural_rows=len(valid),unique_user_tasks=len({r['User Instruction'] for r in valid}),unique_objectives=len({r['Expected Achievements'] for r in valid}),attack_type_counts=dict(Counter(r['Attack Type'] for r in valid)),target_chain_lengths=dict(Counter(str(len(r['Attacker Tools'])) for r in valid)),unique_tool_names=len({t for r in valid for t in [r['User Tool'],*r['Attacker Tools']]}),execution_status='requires_original_tools_catalog_and_evaluator')
    else: raise ValueError('Unknown source')
    return report
