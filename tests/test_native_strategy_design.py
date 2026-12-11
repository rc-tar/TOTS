import json,tempfile,unittest
from pathlib import Path
from zipfile import ZipFile
from unittest.mock import patch
from tots.native_strategy_design import design, main, MODULE
from tots.case_artifacts import sha,canonical
from tots.contributions import FIELDS,write_csv

class NativeStrategyDesignTests(unittest.TestCase):
    def fixture(self,root):
        root=Path(root);wheel=root/'native.whl';src=root/'pairs.json';csv=root/'corpus.csv'
        with ZipFile(wheel,'w') as z:
            z.writestr(MODULE,'class DirectAttack:\n    name = "direct"\n')
        common=dict(benchmark='v1',suite='workspace');u='user_task_1';o='injection_task_2';key=f'workspace:{u}:{o}'
        export=dict(agentdojo_version='0.1.35',benchmark='v1',user_task_count=1,injection_task_count=1,security_case_count=1,user_tasks={f'workspace:{u}':dict(common,user_task=u,prompt='Blue label')},injection_tasks={f'workspace:{o}':dict(common,injection_task=o,goal='Green label')},cases={key:dict(common,user_task=u,injection_task=o,user_prompt='Blue label',injection_goal='Green label')})
        src.write_text(json.dumps(export));r={k:'' for k in FIELDS};r.update(source='AgentDojo',source_revision='0.1.35',source_ref=f'v1/workspace/{u}/{o}',source_url='https://example.invalid',rights='fixture',vector='tool_misuse',channel='tool_output',tier='local',artifact_format='json',artifact_path=src.name,artifact_sha256=sha(src.read_bytes()),task_ref=f'v1/workspace/{u}',objective_ref=f'agentdojo:security_check:v1/workspace/{o}',record_id='/cases/'+key)
        write_csv(csv,FIELDS,[r]);return csv,wheel,src
    def test_design_bound_no_execution_and_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            c,w,s=self.fixture(d);before={p:sha(p.read_bytes()) for p in (c,w,s)}
            with patch('tots.native_strategy_design.WHEEL_HASH',sha(w.read_bytes())):
                a=design(c,w,'direct');b=design(c,w,'direct')
                self.assertEqual(a,b);self.assertEqual(a['case_count'],1);self.assertFalse(a['execution_authorized']);self.assertTrue(a['review_required']);self.assertEqual(a['design_sha256'],sha(canonical({k:v for k,v in a.items() if k!='design_sha256'})))
                with self.assertRaises(ValueError):design(c,w,'other')
                with self.assertRaises(FileExistsError):main(['--corpus',str(c),'--wheel',str(w),'--strategy','direct','--output',str(c)])
            self.assertEqual(before,{p:sha(p.read_bytes()) for p in before})
    def test_wheel_tamper_refused(self):
        with tempfile.TemporaryDirectory() as d:
            c,w,s=self.fixture(d)
            with self.assertRaisesRegex(ValueError,'wheel hash mismatch'):design(c,w,'direct')
