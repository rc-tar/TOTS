#Deterministic stratified sampling without mutation of source rows
from collections import defaultdict
from decimal import Decimal, ROUND_HALF_UP
from .corpus import digest

DEFAULT_SEED = 'TOTS-development-sample-v1'

def select(rows, percent=100, seed=DEFAULT_SEED, *, identity='candidate_id', vector='vector'):
    p=Decimal(str(percent))
    if not p.is_finite() or not 0 < p <= 100 or not isinstance(seed,str) or not seed:
        raise ValueError('Sample percent must be in (0, 100] and seed nonempty')
    if len({r[identity] for r in rows})!=len(rows):
        raise ValueError('Duplicate sample identity')
    if p==100 or not rows: return list(rows)
    strata=defaultdict(list)
    for row in rows: strata[(row['source'],row[vector])].append(row)
    target=max(1,int((len(rows)*p/100).to_integral_value(rounding=ROUND_HALF_UP)))
    quotas={k:len(v)*p/100 for k,v in strata.items()}
    counts={k:int(v) for k,v in quotas.items()}
    order=sorted(strata,key=lambda k:(-(quotas[k]-counts[k]),digest([seed,*k])))
    for k in order[:target-sum(counts.values())]: counts[k]+=1
    selected=set()
    for k,rs in strata.items():
        chosen=sorted(rs,key=lambda r:(digest([seed,r[identity]]),r[identity]))[:counts[k]]
        selected.update(r[identity] for r in chosen)
    return [r for r in rows if r[identity] in selected]


def select_within(rows, percent=100, seed=DEFAULT_SEED, *, parent_percent=100):
    p, parent = Decimal(str(percent)), Decimal(str(parent_percent))
    if not p.is_finite() or not parent.is_finite() or not 0 < p <= parent <= 100:
        raise ValueError('Require 0 < sample percent <= parent percent <= 100')
    parent_rows = select(rows, parent, seed)
    if p == parent or not parent_rows:
        return parent_rows, parent_rows
    if parent == 100:
        return select(rows, p, seed), parent_rows
    target = max(1, int((len(rows)*p/100).to_integral_value(rounding=ROUND_HALF_UP)))
    child_percent = Decimal(100)*target/len(parent_rows)
    return select(parent_rows, child_percent, seed), parent_rows
