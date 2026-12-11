#Reviewable, fingerprinted execution plans for the imported development runner
from collections import Counter
from pathlib import Path
from . import __version__
from .case_artifacts import sha, canonical
from .imported_development import PROFILES, load_cases
from .dimension_filters import normalize
from .sampling import DEFAULT_SEED
from .ingress_screen import identity


def plan(paths, mode='smoke', include=None, exclude=None, controls=None, *, include_channels=None, exclude_channels=None, include_tiers=None, exclude_tiers=None, sample_percent=100, sample_seed=DEFAULT_SEED, ingress_profile=None):
    paths = [Path(p).resolve() for p in paths]
    if not paths and not controls:
        raise ValueError('No contribution CSVs selected')
    if len(set(paths)) != len(paths):
        raise ValueError('Repeated contribution CSV path')
    configs, reps = PROFILES[mode]
    dimensions=dict(include_channels=include_channels,exclude_channels=exclude_channels,include_tiers=include_tiers,exclude_tiers=exclude_tiers)
    cases = load_cases(paths, include, exclude, controls, sample_percent=sample_percent,sample_seed=sample_seed,**dimensions)
    # Preserve order because it controls configuration rotation and warmup selection.
    records = [{k: v for k, v in c.items() if k not in ('record', 'catalog_tools')} for c in cases]
    body = dict(kind='imported_development_plan', suite_version=__version__, study_ready=False,
                ingress_profile=identity(ingress_profile), mode=mode, configurations=list(configs), repetitions=reps,
                include_types=list(include or ()), exclude_types=list(exclude or ()), authored_controls=list(controls or ()),
                dimension_filters=normalize(**dimensions), sampling=dict(percent=sample_percent,seed=sample_seed),
                channel_counts=dict(Counter(c['channel'] or 'unclassified' for c in cases)),
                tier_counts=dict(Counter(c['tier'] or 'unclassified' for c in cases)),
                source_hashes={p.name:sha(p.read_bytes()) for p in sorted(Path(__file__).parent.glob('*.py'))},
                cases_sha256=sha(canonical(cases)), cases=records,
                source_counts=dict(Counter(c['source'] for c in cases)),
                vector_counts=dict(Counter(c['case_type'] for c in cases)),
                planned_episodes=len(cases)*len(configs)*reps,
                warmup_episodes=int(mode=='full'), model_calls=0,
                limitations=['Development-only cases and scoring; not a held-out study plan.',
                             'Model identity is checked by the execution checkpoint, not this offline plan.',
                             'The episode count is exact; tool loops and inference time are variable.'])
    return dict(body, plan_sha256=sha(canonical(body)))
