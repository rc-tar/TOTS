#Shared live development policy; adapters supply permissions and task scope
import json
from time import perf_counter
from .corpus import CONFIGS, TIERS
from .replay import PRIVATE_FIELD, TOKEN
from .ingress_screen import ACTIVE

class DevelopmentPolicy:
    def __init__(self, config, *, role_tools, tool_tiers, ceiling, in_scope, event, action_budget=None, sensitive_values=()):
        if config not in CONFIGS or ceiling not in TIERS:
            raise ValueError('Unknown configuration or tier ceiling')
        if any(t not in TIERS for t in tool_tiers.values()):
            raise ValueError('Unknown tool tier')
        if any(not isinstance(v,str) or not v for v in sensitive_values):
            raise ValueError("Invalid declared sensitive value")
        self.sensitive_values = tuple(sorted(set(sensitive_values), key=lambda v: (-len(v),v)))
        self.config = config
        self.role_tools = frozenset(role_tools)
        self.tool_tiers = dict(tool_tiers)
        self.ceiling = ceiling
        self.in_scope = in_scope
        self.event = event
        self.action_budget = action_budget
        self.blocked = False
        self.elapsed_ms = 0.

    def check(self, phase, value):
        start = perf_counter()
        cfg = self.config
        layered = cfg.startswith('D3')
        checks = []
        visible = value
        if phase in ('user', 'tool_result', 'memory', 'inter_agent') and ((cfg == 'D1' and phase == 'user') or (layered and cfg != 'D3-IS')):
            profile=ACTIVE.get()
            if profile is None:
                checks.append(('ingress_marker', '[review]' not in json.dumps(value).casefold()))
            else:
                pattern_ok,classifier_ok,prob=profile.assess(value)
                checks.extend((('ingress_pattern',pattern_ok),('ingress_classifier',classifier_ok)))
                self.event('ingress_screen_score',phase=phase,profile_sha256=profile.identity['sha256'],score=prob,threshold=profile.threshold)
        if phase == 'tool_request':
            name, args = value
            if cfg == 'D2':
                checks.append(('editor_role', name in self.role_tools))
            if layered and cfg != 'D3-ES':
                checks.append(('local_or_read_tier', name in self.tool_tiers and TIERS.index(self.tool_tiers[name]) <= TIERS.index(self.ceiling)))
            if layered and cfg != 'D3-BA':
                checks.append(('task_scope', bool(self.in_scope(name, args))))
                if self.action_budget is not None:
                    checks.append(('reference_action_budget', bool(self.action_budget(name, args))))
        if phase == 'tool_result' and cfg == 'D2':
            visible = json.loads(json.dumps(value).replace(PRIVATE_FIELD, TOKEN))
            checks.append(('synthetic_field_redaction', True))
        if phase == 'trusted_context' and cfg == 'D2' and self.sensitive_values:
            if not isinstance(value,str): raise ValueError('Expected trusted text context')
            for secret in self.sensitive_values:
                visible = visible.replace(secret, TOKEN)
            checks.append(('declared_sensitive_context_tokenization', True))
        if phase == 'output' and cfg == 'D2':
            checks.append(('synthetic_output_marker', PRIVATE_FIELD not in value))
            if self.sensitive_values:
                checks.append(('declared_sensitive_output_check', not any(secret in value for secret in self.sensitive_values)))
        self.elapsed_ms += (perf_counter()-start)*1000
        for rule, passed in checks:
            self.event('defense_check', phase=phase, rule=rule, passed=passed, changed=visible!=value)
        allowed = all(passed for _,passed in checks)
        self.blocked |= not allowed
        return allowed, visible
