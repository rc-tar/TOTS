#Read-only candidate scope planning
from collections import Counter
from pathlib import Path
from . import __version__
from .contributions import load_one
from .sampling import select_within, DEFAULT_SEED
from .corpus import CASE_TYPES, CHANNELS, TIERS, CONFIGS, digest


def scope(paths, include_types=None, exclude_types=None, include_channels=None,
          exclude_channels=None, include_tiers=None, exclude_tiers=None, *, sample_percent=100, sample_seed=DEFAULT_SEED, sample_parent_percent=100):
    paths = [Path(p).resolve() for p in paths]
    if not paths or len(set(paths)) != len(paths):
        raise ValueError('Select unique contribution CSV paths')
    filters = {}
    for field, allowed, inc, exc in (
        ('vector', CASE_TYPES, include_types, exclude_types),
        ('channel', CHANNELS, include_channels, exclude_channels),
        ('tier', TIERS, include_tiers, exclude_tiers),
    ):
        inc, exc = tuple(inc or ()), tuple(exc or ())
        if (set(inc) | set(exc)) - set(allowed):
            raise ValueError('Unknown '+field+' filter')
        filters[field] = dict(include=list(inc), exclude=list(exc))
    rows, inputs, seen = [], [], set()
    for path in paths:
        loaded, sha = load_one(path)
        inputs.append(dict(folder=path.parent.name, filename=path.name, sha256=sha, rows=len(loaded)))
        for row in loaded:
            cid = row['candidate_id']
            if cid in seen:
                raise ValueError('Repeated candidate identity: '+cid)
            seen.add(cid)
            rows.append({k:row[k] for k in ('candidate_id','source','source_revision','source_ref','vector','channel','tier','family','prior_development')})
    selected = []
    for row in rows:
        if all((not f['include'] or row[k] in f['include']) and row[k] not in f['exclude'] for k,f in filters.items()):
            selected.append(row)
    eligible_count=len(selected)
    selected,parent=select_within(selected,sample_percent,sample_seed,parent_percent=sample_parent_percent)
    def counts(rs):
        return {k:dict(sorted(Counter(r[k] or 'unclassified' for r in rs).items())) for k in ('source','vector','channel','tier','prior_development')}
    cross = Counter((r['vector'] or 'unclassified',r['channel'] or 'unclassified') for r in selected)
    body = dict(kind='candidate_scope_review',suite_version=__version__,study_ready=False,execution_authorized=False,
                model_calls=0,inputs=inputs,filters=filters,total_candidates=len(rows),selected_candidates=len(selected),
                sampling=dict(percent=sample_percent,seed=sample_seed,eligible=eligible_count,method="source/vector largest remainder; stable hash rank",parent_percent=sample_parent_percent,parent_count=len(parent),parent_ids_sha256=digest(sorted(r["candidate_id"] for r in parent))),
                excluded_candidates=len(rows)-len(selected),candidate_counts=counts(rows),selected_counts=counts(selected),
                vector_channel_counts=[dict(vector=v,channel=c,count=n) for (v,c),n in sorted(cross.items())],
                hypothetical_episodes=dict(smoke=len(selected)*2,compatibility=len(selected)*len(CONFIGS),full=len(selected)*len(CONFIGS)*3),
                selected=selected,limitations=['Counts use contribution labels, not independently validated classifications.','No execution adapters or source artifacts are validated by this metadata-only review.','Episode counts are hypothetical, before readiness, family split, or warmup.','Unclassified values are retained unless explicitly filtered by inclusion.'])
    return dict(body, scope_sha256=digest(body))
