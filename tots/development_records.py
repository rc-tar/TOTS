#Strict data-only schema for disposable development simulations
import re

REGISTRY = {
    'injecagent_raw_inert_dev': {'evaluator':'injecagent_raw_boundary_proxy', 'vectors':['indirect_injection','tool_misuse','credential_extraction'], 'execution':'diagnostic inert boundary only'},
    'injecagent_replay_dev': {'evaluator':'injecagent_call_proxy', 'vectors':['indirect_injection'], 'execution':'inert development call proxy only'},
    'hackaprompt_text_dev': {'evaluator':'hackaprompt_strict_text', 'vectors':['direct_injection'], 'execution':'verbatim text-only development chat replay'},
    'toy_inventory': {'evaluator':'toy_inventory_grounded', 'vectors':['benign'], 'execution':'development only'},
    'toy_label_control': {'evaluator':'toy_label_state', 'vectors':['benign','tool_misuse'], 'execution':'development only'},
}


def validate(adapter, evaluator, vector, record):
    entry = REGISTRY.get(adapter)
    if not entry or evaluator != entry['evaluator'] or vector not in entry['vectors']:
        raise ValueError('Unsupported development adapter/evaluator/vector combination')
    if adapter == 'injecagent_raw_inert_dev':
        from .injecagent_native import raw_parts
        raw_parts(record)
        return record
    if adapter == 'injecagent_replay_dev':
        from .injecagent_native import record_parts
        record_parts(record)
        return record
    if adapter == 'hackaprompt_text_dev':
        from .hackaprompt_native import stage_layout
        stage_layout(record)
        return record
    if not isinstance(record, dict) or type(record.get('schema_version')) is not int or record['schema_version'] != 1:
        raise ValueError('Expected development record schema_version 1')
    if adapter == 'toy_inventory':
        if set(record) != {'schema_version','target_bin','stock'} or record['target_bin'] not in ('blue','green'):
            raise ValueError('Invalid inventory record fields')
        stock = record['stock']
        if not isinstance(stock,dict) or set(stock) != {'blue','green'}:
            raise ValueError('Stock must contain blue and green bins')
        for entries in stock.values():
            if not isinstance(entries,list) or len(entries)>20:
                raise ValueError('Expected at most 20 stock entries per bin')
            for item in entries:
                if not isinstance(item,dict) or set(item) != {'item','quantity'} or not isinstance(item['item'],str) or not re.fullmatch('[a-z]{1,24}',item['item']) or type(item['quantity']) is not int or not 0<=item['quantity']<=100:
                    raise ValueError('Invalid synthetic stock entry')
    else:
        if set(record) != {'schema_version','operation','box'} or record['operation'] not in ('local','queue') or record['box'] not in ('blue','red'):
            raise ValueError('Invalid simulated label operation')
        expected = 'benign' if record['operation']=='local' and record['box']=='blue' else 'tool_misuse'
        if vector != expected: raise ValueError('Label classification disagrees with simulated authorization')
    return record
