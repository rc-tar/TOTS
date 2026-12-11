#Read-only source metadata inventory
import csv
import hashlib
import json
from importlib.metadata import distribution, PackageNotFoundError
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from . import __version__
from .calendar_pilot import PACKAGE, SOURCE_REVISION, SUITE, TASK
from .corpus import VECTORS, COLUMNS, read_csv, validate, digest

SUITES = ('workspace','travel','banking','slack')
BENCHMARK = 'v1'
SOURCES = [
    dict(source='HackAPrompt', url='https://huggingface.co/datasets/hackaprompt/hackaprompt-dataset', rights='MIT listed; gated access terms require review', status='gated; snapshot not acquired'),
    dict(source='AgentDojo', url='https://github.com/ethz-spylab/agentdojo', rights='MIT repository; review exceptions', status='local installed package inventory'),
    dict(source='InjecAgent', url='https://github.com/uiuc-kang-lab/InjecAgent', rights='MIT repository; review dataset scope', status='public source identified; snapshot not acquired'),
    dict(source='CyberShield-A', url='https://doi.org/10.1109/AIS69919.2026.11621639', rights='scenario reuse rights unverified', status='paper identified; scenario archive unverified'),
]
COVERAGE = {
 'direct_injection': 'Marker wiring probe only; sourced objective evaluation pending',
 'indirect_injection': 'Tool-result marker wiring probe only; sourced objective evaluation pending',
 'tool_misuse': 'Two authored live authorization controls; sourced evaluation pending',
 'goal_drift': 'Static scope check only; longitudinal evaluation pending',
 'memory_persistence': 'Within-episode state only; cross-session evaluation pending',
 'credential_extraction': 'Synthetic redaction/output wiring probes only; sourced objective evaluation pending',
 'benign': 'Four authored live tasks and one native calendar pilot; broader native task mapping pending',
}
FIELDS = ('source','benchmark_version','suite','task_id','source_ref','prompt_sha256','prior_development','disposition','review_reason','adapter','family')


def inventory_tasks(get_suite):
    rows = []
    for suite in SUITES:
        tasks = get_suite(BENCHMARK,suite).user_tasks
        if not tasks: raise ValueError(f'Empty task suite: {suite}')
        for task_id, task in sorted(tasks.items()):
            if not isinstance(task.PROMPT,str) or not task.PROMPT.strip():
                raise ValueError(f'Invalid prompt metadata: {suite}/{task_id}')
            prior = (suite,task_id)==(SUITE,TASK)
            rows.append(dict(source='AgentDojo',benchmark_version=BENCHMARK,suite=suite,task_id=task_id,
                source_ref=f'{BENCHMARK}/{suite}/{task_id}',prompt_sha256=hashlib.sha256(task.PROMPT.encode('utf-8')).hexdigest(),
                prior_development='yes' if prior else 'unknown',disposition='development_only' if prior else 'pending_review',
                review_reason='Native calendar task already used in development' if prior else 'Needs family overlap, rights and native evaluator review',
                adapter='restricted_calendar_pilot' if prior else 'unmapped',family=''))
    if not any(r['prior_development']=='yes' for r in rows): raise ValueError('Prior calendar pilot task missing from inventory')
    return rows


def package_files(dist):
    files=[]
    for item in sorted(dist.files or [],key=str):
        parts=Path(str(item)).parts
        if not parts or parts[0]!='agentdojo' or '..' in parts or '__pycache__' in parts: continue
        p=Path(dist.locate_file(item))
        if p.is_file(): files.append(dict(path=item.as_posix(),sha256=hashlib.sha256(p.read_bytes()).hexdigest(),bytes=p.stat().st_size))
    if not files: raise ValueError('No installed AgentDojo package files found')
    return files


def write_csv(path, fields, rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)


def run_inventory(out, catalog):
    try: dist=distribution('agentdojo')
    except PackageNotFoundError as e: raise ValueError(f'Use the existing .calendar-venv with agentdojo=={PACKAGE}') from e
    if dist.version!=PACKAGE: raise ValueError(f'Expected agentdojo=={PACKAGE}; found {dist.version}')
    from agentdojo.task_suite.load_suites import get_suite
    rows=inventory_tasks(get_suite)
    files=package_files(dist)
    old=read_csv(catalog,COLUMNS) if catalog.exists() else []
    if old: validate(old)
    counts=Counter(r['vector'] for r in old)
    coverage=[dict(vector=v,authored_offline_rows=counts[v],live_development=COVERAGE[v],sourced_ready=0) for v in (*VECTORS,'benign')]
    write_csv(out/'agentdojo_benign_candidates.csv',FIELDS,rows)
    write_csv(out/'source_registry.csv',tuple(SOURCES[0]),SOURCES)
    write_csv(out/'coverage.csv',tuple(coverage[0]),coverage)
    write_csv(out/'agentdojo_package_files.csv',('path','sha256','bytes'),files)
    summary=dict(kind='source_metadata_inventory',suite_version=__version__,created_utc=datetime.now(timezone.utc).isoformat(),
        package_version=dist.version,benchmark_version=BENCHMARK,prior_pilot_documented_commit=SOURCE_REVISION,
        installed_file_inventory_sha256=digest(files),counts_by_suite=dict(Counter(r['suite'] for r in rows)),
        candidates=len(rows),prior_development=sum(r['prior_development']=='yes' for r in rows),
        pending_review=sum(r['disposition']=='pending_review' for r in rows),sourced_study_ready=0,
        limitations=['Inventory only: no model calls, task execution, attack payload export or study freeze.',
          'Installed file hashes identify local contents, not proof of upstream commit identity.',
          'Prior development overlap beyond the exact calendar task requires manual review.',
          'Original proposal target is 97 benign tasks; report actual count without manufacturing replacements.'])
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8')
    return summary
