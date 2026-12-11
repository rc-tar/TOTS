#Metadata-only channel/tier filters shared by planning and execution
from .corpus import CHANNELS, TIERS


def normalize(include_channels=None, exclude_channels=None, include_tiers=None, exclude_tiers=None):
    result = {}
    for field, allowed, inc, exc in (
        ('channel', CHANNELS, include_channels, exclude_channels),
        ('tier', TIERS, include_tiers, exclude_tiers),
    ):
        inc, exc = list(inc or ()), list(exc or ())
        if (set(inc) | set(exc)) - set(allowed):
            raise ValueError('Unknown '+field+' filter')
        result[field] = dict(include=inc, exclude=exc)
    return result


def matches(row, filters):
    return all((not f['include'] or row.get(k) in f['include']) and row.get(k) not in f['exclude'] for k,f in filters.items())
