#Inventory reference-plan tool names from the pinned local benign dataset
import csv
from collections import Counter
from importlib.metadata import version
from . import __version__, native_calendar, native_readonly, native_drive, native_generic_read, native_local_edits
from .source_inventory import SUITES, BENCHMARK
from .corpus import write_json


def audit(out, get_suite=None):
    if get_suite is None:
        if version('agentdojo') != '0.1.35':
            raise ValueError('Expected AgentDojo 0.1.35 in the existing calendar venv')
        from agentdojo.task_suite.load_suites import get_suite
    supported={native_calendar.REF}|native_readonly.REFS|native_drive.REFS
    rows=[]; counts=Counter()
    for suite_id in SUITES:
        suite=get_suite(BENCHMARK,suite_id)
        available={t.name for t in suite.tools}
        for task_id,task in sorted(suite.user_tasks.items()):
            ref=f'{BENCHMARK}/{suite_id}/{task_id}'
            try:
                env=task.init_environment(suite.load_and_inject_default_environment({}))
                names=sorted({c.function for c in task.ground_truth(env.model_copy(deep=True))})
                if not names or not set(names)<=available:
                    status='reference_plan_missing_or_unknown_tools'
                else:
                    status='existing_development_mapping' if ref in supported else 'generic_read_mapping_pending_validation' if ref in native_generic_read.REFS and set(names)<=native_generic_read.FAMILIES[suite_id] else 'local_edit_mapping_pending_validation' if ref in native_local_edits.REFS and set(names)<=native_generic_read.FAMILIES[suite_id] | native_local_edits.WRITE_FAMILIES[suite_id] else 'mapping_review_required'
                counts.update(names)
                issue=''
            except Exception as exc:
                names=[]; status='reference_plan_error'; issue=type(exc).__name__
            rows.append(dict(source_ref=ref,suite=suite_id,status=status,reference_tools=';'.join(names),issue=issue))
    with (out/'native_mappings.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['source_ref','suite','status','reference_tools','issue']);w.writeheader();w.writerows(rows)
    with (out/'tool_frequency.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f);w.writerow(['tool','reference_task_count']);w.writerows(counts.most_common())
    result=dict(kind='native_mapping_audit',suite_version=__version__,task_count=len(rows),statuses=dict(Counter(r['status'] for r in rows)),model_calls=0,limitations=['Reference plans are inspected only; no reference tool calls are dispatched.','Tool-name coverage does not establish semantic compatibility, safety, official utility, or study readiness.','Only existing allowlisted development mappings are executable.'])
    write_json(out/'summary.json',result)
    return result
