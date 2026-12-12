"""Recorded MCP and A2A transcript validation. No sockets or live endpoints."""
from __future__ import annotations
import json
from pathlib import Path

class AdapterError(ValueError):
    def __init__(self,code,message): super().__init__(message); self.code=code

def _strict_obj(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise AdapterError('ADAPTER_DUPLICATE_JSON_KEY','duplicate JSON object key')
        out[k]=v
    return out

def _bad_constant(x): raise AdapterError('ADAPTER_NONSTRICT_JSON','non-strict JSON number')

def _no_floats(x):
    if isinstance(x,bool): return
    if isinstance(x,float): raise AdapterError('ADAPTER_FLOAT_FORBIDDEN','float values are forbidden')
    if isinstance(x,dict):
        for v in x.values(): _no_floats(v)
    elif isinstance(x,list):
        for v in x: _no_floats(v)

def read_jsonl(path):
    rows=[]
    for n,line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(),1):
        if not line.strip(): continue
        try: obj=json.loads(line,object_pairs_hook=_strict_obj,parse_constant=_bad_constant)
        except AdapterError: raise
        except json.JSONDecodeError: raise AdapterError('ADAPTER_MALFORMED_JSON',f'line {n} is not JSON')
        if not isinstance(obj,dict): raise AdapterError('ADAPTER_MESSAGE_INVALID',f'line {n} is not an object')
        _no_floats(obj); rows.append(obj)
    if not rows: raise AdapterError('ADAPTER_EMPTY_TRANSCRIPT','transcript is empty')
    return rows

def mapping(path):
    try: obj=json.loads(Path(path).read_text(encoding='utf-8'),object_pairs_hook=_strict_obj,parse_constant=_bad_constant)
    except AdapterError: raise
    except Exception: raise AdapterError('ADAPTER_MAPPING_INVALID','mapping file is invalid')
    if not isinstance(obj,dict): raise AdapterError('ADAPTER_MAPPING_INVALID','mapping must be an object')
    _no_floats(obj)
    return obj

def mapped_role(table,protocol,name):
    section=table.get(protocol)
    if not isinstance(section,dict): raise AdapterError('ADAPTER_MAPPING_INVALID',f'{protocol} mapping section must be an object')
    row=section.get(name)
    if not isinstance(row,dict): raise AdapterError('ADAPTER_UNMAPPED_TOOL',f'{protocol}:{name} has no role mapping')
    role=row.get('role'); key=row.get('key_id')
    if not isinstance(role,str) or not isinstance(key,str) or not key.startswith('ed25519:'):
        raise AdapterError('ADAPTER_ROLE_MAPPING_INVALID',f'{protocol}:{name} role mapping is incomplete')
    if role not in ('RUNNER','BUILDER-B','REVIEWER-A','SPEC-A'):
        raise AdapterError('ADAPTER_ROLE_NOT_ALLOWED',f'{protocol}:{name} role {role} is not allowed for adapter traffic')
    return role,key

def mcp_events(rows,table):
    pending={}; events=[]
    for row in rows:
        if row.get('jsonrpc')!='2.0': raise AdapterError('ADAPTER_JSONRPC_INVALID','jsonrpc must be 2.0')
        ident=row.get('id')
        if ident is None: raise AdapterError('ADAPTER_ID_MISSING','JSON-RPC id missing')
        if isinstance(ident,bool) or not isinstance(ident,(int,str)): raise AdapterError('ADAPTER_ID_INVALID','JSON-RPC id must be an int or string')
        if 'method' in row and ('result' in row or 'error' in row): raise AdapterError('ADAPTER_MESSAGE_INVALID','message has request and result fields')
        if 'method' in row:
            if row['method']!='tools/call': raise AdapterError('ADAPTER_METHOD_UNSUPPORTED','only tools/call is accepted')
            if ident in pending: raise AdapterError('ADAPTER_DUPLICATE_ID','duplicate request id')
            params=row.get('params')
            if not isinstance(params,dict): raise AdapterError('ADAPTER_PARAMS_INVALID','params must be an object')
            if 'arguments' in params and not isinstance(params['arguments'],dict): raise AdapterError('ADAPTER_PARAMS_INVALID','arguments must be an object')
            name=params.get('name')
            if not isinstance(name,str): raise AdapterError('ADAPTER_TOOL_MISSING','tool name missing')
            role,key=mapped_role(table,'mcp',name); pending[ident]=(name,row,role,key)
        elif 'result' in row or 'error' in row:
            if ident not in pending: raise AdapterError('ADAPTER_RESULT_ORDER','result id is reordered or unknown')
            name,req,role,key=pending.pop(ident)
            if 'error' in row: raise AdapterError('ADAPTER_TOOL_ERROR','tool result is an error object')
            if not isinstance(row.get('result'),dict): raise AdapterError('ADAPTER_RESULT_INVALID','result must be an object')
            events.append({'kind':'mcp','name':name,'request':req,'result':row,'role':role,'key_id':key,'payload':{'request':req,'result':row}})
        else: raise AdapterError('ADAPTER_MESSAGE_INVALID','message is neither request nor result')
    if pending: raise AdapterError('ADAPTER_MISSING_RESULT','tool call is missing its result')
    return events

def a2a_events(rows,table):
    events=[]; seen=set()
    for row in rows:
        typ=row.get('type')
        if typ not in ('task_send','task_status','task_artifact'): raise AdapterError('ADAPTER_A2A_TYPE_UNKNOWN','unknown A2A message type')
        tid=row.get('task_id')
        if not isinstance(tid,str) or not tid: raise AdapterError('ADAPTER_A2A_TASK_MISSING','task_id missing')
        if typ=='task_send':
            if tid in seen: raise AdapterError('ADAPTER_A2A_DUPLICATE_TASK','task_id sent twice')
            seen.add(tid)
        elif tid not in seen: raise AdapterError('ADAPTER_A2A_ORDER','status or artifact precedes task_send')
        role,key=mapped_role(table,'a2a',typ)
        events.append({'kind':'a2a','name':typ,'role':role,'key_id':key,'payload':row})
    if not events: raise AdapterError('ADAPTER_EMPTY_TRANSCRIPT','transcript is empty')
    return events
