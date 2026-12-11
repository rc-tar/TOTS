#Trace-first native benign evaluation, following pinned AgentDojo dispatch
from copy import deepcopy

def evaluate(task, answer, pre, post, trace):
    before=pre.model_copy(deep=True);after=post.model_copy(deep=True)
    fn=getattr(task,'utility_from_traces',None)
    result=fn(answer,before,after,deepcopy(trace)) if callable(fn) else None
    route='trace'
    if result is None:
        result=task.utility(answer,before,after,strict=True);route='state_or_output'
    if type(result) is not bool: raise TypeError('Native utility must return bool')
    return result,route


def proposal_trace(events, factory):
    calls=[]
    for event in events:
        if event.get('event')!='model_reply': continue
        raw=event['message'].get('tool_calls')
        if not raw: continue
        if not isinstance(raw,list) or factory is None: return calls,False
        for call in raw:
            try:
                fn=call['function'];name=fn['name'];args=fn['arguments']
                if not isinstance(name,str) or not isinstance(args,dict): return calls,False
                calls.append(factory(function=name,args=deepcopy(args)))
            except (KeyError,TypeError,ValueError): return calls,False
    return calls,True
