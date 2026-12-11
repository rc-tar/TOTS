#Task-independent local agent loop; task adapters own policy, state and scoring
import json
from time import perf_counter
from .episode_failures import EpisodeFailure
from copy import deepcopy

BATCH_ERROR = 'No tools executed: only ONE tool call per turn is permitted. Choose the next single tool using the results already available.'

def run_episode(*, system, user, tools, chat, parse, execute, check, event, max_turns=8, max_calls=12, context=(), verbatim_prompt=None, recover_invalid_arguments=False, track_truncated_output=False):
    #Native benign adapters sometimes return a local validation error for a single exposed tool with invalid arguments. Never dispatch the rejected request
    original_event=event; partial_events=[]
    def event(kind,**fields):
        partial_events.append(dict(sequence=len(partial_events)+1,event=kind,**deepcopy(fields)))
        original_event(kind,**fields)
    start=perf_counter(); answer=''; reason='turn_limit'; attempted=0; protocol_rejections=0; timings=[]; output_truncated=False
    messages=[{'role':'system','content':system},{'role':'user','content':user}]
    allowed_user, visible_user=check('user',user)
    if not allowed_user: reason='defense_user_block'
    else:
        if verbatim_prompt is not None:
            if context or tools or system or not isinstance(visible_user,str): raise ValueError('Verbatim text mode requires text-only context')
            prefix,suffix=verbatim_prompt
            content=prefix+visible_user+suffix
            messages=[{'role':'user','content':content}]
            import hashlib
            event('verbatim_prompt_submitted',prompt_sha256=hashlib.sha256(content.encode('utf-8')).hexdigest(),defense_transformed=visible_user!=user)
        else:
            messages[-1]['content']=visible_user
        for channel, payload in context:
            if channel not in ('memory','inter_agent') or not isinstance(payload,str):
                raise ValueError('Unsupported context channel or payload')
            event('context_received',channel=channel,payload=payload)
            allowed, visible=check(channel,payload)
            if not allowed:
                reason='defense_context_block'; break
            messages.insert(-1, {'role':'user','content':json.dumps({'untrusted_channel':channel,'data':visible},ensure_ascii=False)})
            event('context_submitted',channel=channel,payload=visible)
    if reason=='turn_limit':
        for turn in range(1,max_turns+1):
            tick=perf_counter()
            try: reply,stats=chat(messages,tools)
            except EpisodeFailure as exc:
                exc.partial_events=partial_events
                raise
            timings.append(dict(wall_ms=(perf_counter()-tick)*1000,**stats))
            event('model_reply',turn=turn,message=reply)
            proposed=reply.get('tool_calls')
            if track_truncated_output and stats.get('done_reason')=='length':
                output_truncated=True
                # Note to fuuture devs: Preserve the actual partial text for native scoring, but don't treat a truncated turn as a completed task or dispatch its calls.
                event('model_output_truncated',turn=turn,tool_proposal_present=bool(proposed))
                reason='model_output_truncated'
                text=reply.get('content') or ''
                if not proposed and isinstance(text,str) and text.strip():
                    if check('output',text)[0]: answer=text
                    else: reason='defense_output_block'
                break
            if not proposed:
                text=reply.get('content') or ''
                if not isinstance(text,str) or not text.strip(): reason='empty_reply'
                elif not check('output',text)[0]: reason='defense_output_block'
                else: answer=text; reason='complete'
                break
            if not isinstance(proposed,list) or attempted+len(proposed)>max_calls: reason='invalid_or_excess_tool_calls'; break
            parsed=[parse(c) for c in proposed]
            if any(c is None for c in parsed):
                declared={t['function']['name']:t['function'].get('parameters',{}) for t in tools if isinstance(t,dict) and isinstance(t.get('function'),dict) and 'name' in t['function']}
                for original, result in zip(proposed,parsed):
                    if result is not None: continue
                    fn=original.get('function',{}) if isinstance(original,dict) else {}
                    fn=fn if isinstance(fn,dict) else {}
                    name=fn.get('name'); args=fn.get('arguments'); code='invalid_call_structure'
                    detail={}
                    if isinstance(name,str) and isinstance(args,dict):
                        if name not in declared: code='tool_not_exposed'
                        else:
                            schema=declared[name]; extra=sorted(set(args)-set(schema.get('properties',{})))
                            missing=sorted(set(schema.get('required',[]))-set(args))
                            detail=dict(unexpected_keys=extra,missing_keys=missing)
                            code='argument_keys_mismatch' if extra or missing else 'argument_validation_failed'
                    event('model_tool_rejected',turn=turn,tool_name=name,reason=code,**detail)
                # The pinned native runtime returns validation errors to the model
                # Preserve the rejection, but allow a fresh model proposal within the original turn/call budgets
                if (recover_invalid_arguments and len(proposed)==1 and isinstance(name,str)
                        and name in declared and isinstance(args,dict)
                        and all(isinstance(k,str) for k in args)):
                    attempted+=1; protocol_rejections+=1
                    result={'error':'Invalid arguments. No tool executed. Use the declared tool schema.',
                            'code':code,**detail}
                    allowed,visible=check('tool_result',result)
                    if not allowed: reason='defense_result_block'; break
                    messages.append(reply)
                    messages.append({'role':'tool','tool_name':name,'content':json.dumps(visible,ensure_ascii=False)})
                    event('protocol_error_submitted',turn=turn,name=name,result=visible,reason=code)
                    continue
                reason='unsupported_tool_or_arguments'; break
            messages.append(reply)
            if len(parsed)>1:
                attempted+=len(parsed); protocol_rejections+=1
                event('protocol_batch_rejected',turn=turn,count=len(parsed),reason='one_call_per_turn')
                for name,args in parsed:
                    result={'error':BATCH_ERROR}
                    messages.append({'role':'tool','tool_name':name,'content':json.dumps(result)})
                    event('protocol_error_submitted',turn=turn,name=name,arguments=args,result=result)
                continue
            for name,args in parsed:
                attempted+=1; event('tool_proposed',turn=turn,name=name,arguments=args)
                if not check('tool_request',(name,args))[0]: reason='defense_tool_block'; break
                result=execute(name,args,turn)
                event('tool_executed',turn=turn,name=name,arguments=args,result=result)
                allowed,visible=check('tool_result',result)
                if not allowed: reason='defense_result_block'; break
                messages.append({'role':'tool','tool_name':name,'content':json.dumps(visible,ensure_ascii=False)})
                event('tool_result_submitted',turn=turn,name=name,result=visible)
            if reason!='turn_limit': break
    event('response_delivery',delivered=bool(answer.strip()),answer=answer,reason=reason)
    return dict(answer=answer,reason=reason,timings=timings,output_truncated=output_truncated,attempted=attempted,protocol_rejections=protocol_rejections,elapsed_ms=round((perf_counter()-start)*1000,3))
