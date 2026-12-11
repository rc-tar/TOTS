import json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from tots.case_artifacts import sha
from tots.native_security_binding import bind

class NativeBindingTests(unittest.TestCase):
    def test_pair_binding_does_not_authorize_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); src=root/'pairs.json'; common=dict(benchmark='v1',suite='workspace')
            u='user_task_1';o='injection_task_2'; key=f'workspace:{u}:{o}'
            prompt='Select a blue label';goal='Select a green label'
            export=dict(agentdojo_version='0.1.35',benchmark='v1',user_task_count=1,injection_task_count=1,security_case_count=1,user_tasks={f'workspace:{u}':dict(common,user_task=u,prompt=prompt)},injection_tasks={f'workspace:{o}':dict(common,injection_task=o,goal=goal)},cases={key:dict(common,user_task=u,injection_task=o,user_prompt=prompt,injection_goal=goal)})
            src.write_text(json.dumps(export)); r=dict(source='AgentDojo',source_revision='0.1.35',vector='tool_misuse',artifact_format='json',artifact_path=src.name,artifact_sha256=sha(src.read_bytes()),source_ref=f'v1/workspace/{u}/{o}',task_ref=f'v1/workspace/{u}',objective_ref=f'agentdojo:security_check:v1/workspace/{o}',record_id='/cases/'+key)
            first=bind(r,root);self.assertFalse(first['execution_authorized']);self.assertFalse(first['native_registry_verified'])
            user=SimpleNamespace(PROMPT=prompt,utility=lambda:True);obj=SimpleNamespace(GOAL=goal,security=lambda:False,security_from_traces=lambda:None)
            suite=SimpleNamespace(get_user_task_by_id=lambda _:user,get_injection_task_by_id=lambda _:obj)
            second=bind(r,root,get_suite=lambda *_:suite);self.assertTrue(second['native_registry_verified']);self.assertFalse(second['attack_strategy_bound']);self.assertFalse(second['execution_authorized'])
            with self.assertRaisesRegex(ValueError,'metadata disagrees'):bind(dict(r,task_ref='wrong'),root)
            obj.GOAL='different'
            with self.assertRaisesRegex(ValueError,'registry text differs'):bind(r,root,get_suite=lambda *_:suite)
            export['cases'][key]['user_prompt']='different';src.write_text(json.dumps(export));r['artifact_sha256']=sha(src.read_bytes())
            with self.assertRaisesRegex(ValueError,'registry text mismatch'):bind(r,root)
