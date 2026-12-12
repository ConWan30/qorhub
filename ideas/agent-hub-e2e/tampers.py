"""Tamper-case evaluation for the v2 integration run."""
from __future__ import annotations
import copy,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from qorhub_replay.strict_json import jcs_bytes,parse_strict_json_bytes
from runtime import copy_fixture,load_contracts
from v06log import init_log,append_contract_pin,hop_body,append_hop
import steps

def _entries(raw): return [parse_strict_json_bytes(x) for x in raw[:-1].split(b'\n')]
def _write(path,entries): path.write_bytes(b'\n'.join(jcs_bytes(x) for x in entries)+b'\n')
def _resign(entry,ce,role='RUNNER'):
    unsigned={k:v for k,v in entry.items() if k!='sig'}
    entry['sig']=Ed25519PrivateKey.from_private_bytes(ce.seed(role)).sign(b'qorhub.log.v0.6\x00'+jcs_bytes(unsigned)).hex()
    return entry

def _checker_case(name,path,pin,fixture,expect=None):
    from qorhub_replay.checker import check_log_bytes
    rep,rc=check_log_bytes(path.read_bytes(),trust_root_pin=pin,mode='v0.5-canonical',optional_checks='none',repo_root=fixture)
    code=(rep.get('reject') or {}).get('code') or rep.get('verdict')
    return {'case':name,'status':'PASS' if rc!=0 and (expect is None or code==expect) else 'FAIL','code':code,'exit':rc}

def run_tamper_cases(res,out,repo,env,ce):
    log=res['log']; pin=res['pin']; fixture=res['fixture']; raw=log.read_bytes(); entries=_entries(raw); cases=[]; td=out/'tampered'; td.mkdir()
    # T1: semantic trust-root mutation; U2 must fail closed.
    e=copy.deepcopy(entries); e[0]['body']['rules_version']='roles.tampered'; p=td/'t1.jsonl'; _write(p,e)
    cases.append(_checker_case('T1-checker-tampered-log',p,pin,fixture,'SCHEMA_ERROR'))
    # T2: the same mutation is caught through reel's native checker path.
    rc,so,se,rr=steps.reel_native(p,pin,fixture); cases.append({'case':'T2-reel-native-tampered-log','status':'PASS' if rc==20 and rr.get('verdict')=='REJECT' else 'FAIL','code':rr.get('error') or rr.get('verdict'),'exit':rc})
    # T3: U6's native verifier must fail closed.
    cfile=res.get('contracts_file') or (out/'ui-contracts.json')
    rc3,so3,se3=steps.ui_run(repo,env,p,pin,cfile)
    try: v3=json.loads(so3).get('verdict')
    except Exception: v3='ERROR'
    cases.append({'case':'T3-ui-tampered-log','status':'PASS' if rc3==20 and v3=='REJECT' else 'FAIL','code':v3,'exit':rc3})
    # T4: harness ledger mutation must fail closed.
    try:
        from qorhub_harness.ledger import StepLedger,generate_keypair,public_key_to_b64
        priv,pub=generate_keypair(); hp=td/'harness.ndjson'; pubp=td/'harness.pub'; pubp.write_text(public_key_to_b64(pub)+'\n')
        led=StepLedger(hp,priv,session_id='u9-t4'); decision={'verdict':'ALLOW','allowed':True}
        led.append('file_read',{'target':'x'},gate_decision=decision,timestamp='2026-12-10T00:00:00Z')
        lines=hp.read_text().splitlines(); obj=json.loads(lines[0]); obj['payload']['target']='tampered'; lines[0]=json.dumps(obj,separators=(',',':'),sort_keys=True); hp.write_text('\n'.join(lines)+'\n')
        rc4,so4,se4=steps.run([sys.executable,'-m','qorhub_harness','verify','--log',str(hp),'--pubkey','@'+str(pubp)],repo,env)
        cases.append({'case':'T4-harness-tampered-ledger','status':'PASS' if rc4!=0 else 'FAIL','code':'ok=false','exit':rc4})
    except Exception as exc: cases.append({'case':'T4-harness-tampered-ledger','status':'FAIL','code':type(exc).__name__,'exit':2})
    # T5: one package file changed before commit while its contract still carries the old tree_sha.
    t5dir=td/'t5'; t5dir.mkdir(); f5,commit5=copy_fixture(t5dir,repo,True); contracts=load_contracts(repo); log5=t5dir/'log.jsonl'
    pin5,h5=init_log(log5,ce); r5=append_contract_pin(log5,h5,ce,contracts,commit5,None)
    b5=hop_body('qorhub-write',contracts['qorhub-write'],r5['head'],commit5,None,'qorhub.log.v0.6',b't5',0)
    append_hop(log5,r5['head'],ce,b5,'RUNNER',2,None)
    cases.append(_checker_case('T5-stale-tree-sha',log5,pin5,f5,'INTERFACE_CONTRACT_STALE_TREE_SHA'))
    # T6: validly signed hop whose input head is not on the spine.
    e=copy.deepcopy(entries); victim=dict(e[-1]); victim['body']=copy.deepcopy(victim['body']); victim['body']['input_head']='0:'+'f'*64; victim=_resign(victim,ce); e[-1]=victim; p=td/'t6.jsonl'; _write(p,e)
    cases.append(_checker_case('T6-input-head-not-on-spine',p,pin,fixture,'INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE'))
    # T7: validly signed hop whose vectors digest differs from the pin.
    e=copy.deepcopy(entries); victim=dict(e[-1]); victim['body']=copy.deepcopy(victim['body']); victim['body']['vectors_digest']='0'*64; victim=_resign(victim,ce); e[-1]=victim; p=td/'t7.jsonl'; _write(p,e)
    cases.append(_checker_case('T7-vectors-digest-mismatch',p,pin,fixture,'INTERFACE_VECTORS_DIGEST_MISMATCH'))
    return cases
