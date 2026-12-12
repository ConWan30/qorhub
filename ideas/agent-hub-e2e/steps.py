"""Native package executions used by the integration runner."""
from __future__ import annotations
import hashlib, json, shutil, sys
from pathlib import Path
from runtime import run

def checker_run(repo,env,log,pin,fixture,report_path):
    rc,out,err=run([sys.executable,'-m','qorhub_replay','--log',str(log),'--trust-root-pin',pin,
        '--mode','v0.5-canonical','--optional-checks','none','--repo-root',str(fixture),'--report-out',str(report_path)],repo,env)
    data=json.loads(report_path.read_text(encoding='utf-8')) if report_path.exists() else {}
    return rc,out,err,data

def harness_run(repo,env):
    return run([sys.executable,'-m','qorhub_harness','check-action','--kind','file_read','--target','ideas/agent-hub-e2e/run_e2e.py'],repo,env)

def loop_run(repo,env,log,pin,fixture):
    return run([sys.executable,'-m','qorhub_loop','--log',str(log),'--trust-root-pin',pin,'--repo-root',str(fixture)],repo,env)

def runner_run(repo,env,log):
    return run([sys.executable,'-m','qorhub_runner','scan','--log',str(log),'--json'],repo,env)

def tools_run(repo,env,log):
    return run([sys.executable,'-m','qorhub_tools','log-fingerprint',str(log)],repo,env)

def ui_run(repo,env,log,pin,contracts_file):
    node=shutil.which('node')
    if not node: return 2,'','node not found'
    return run([node,str(repo/'ideas/agent-hub-ui/verify_cli.mjs'),'--log',str(log),'--trust-root-pin',pin,
        '--mode','v0.5-canonical','--contracts',str(contracts_file)],repo,env)

def reel_native(log,pin,fixture):
    from qorhub_reel.checker_step import verify_log_with_checker
    try:
        report,code=verify_log_with_checker(log,pin,repo_root=fixture)
        return code,json.dumps(report,sort_keys=True,separators=(',',':')),'',report
    except Exception as exc:
        return 20,'',type(exc).__name__,{'verdict':'REFUSE','error':type(exc).__name__}

def advance_snapshot(out,commit,log_head):
    from qorhub_reel.keys import ExampleKeyProvider
    from qorhub_reel.ledger import append_line, tip_hash
    from qorhub_advance.snapshot import SNAPSHOT_SCHEMA, snapshot_from_dict
    kp=ExampleKeyProvider(); signer='QorVolution'; kid=kp.key_id(signer)
    ledger=out/'advance-ledger.jsonl'
    artifact=log_head.split(':',1)[1]
    items=('SCOPE_OK','FROZEN_CLEAN','WORDING_CLEAN','AUTHOR_EMAIL_OK','DRAFT_STATE_OK','SUITES_GREEN','REEL_AUTHOR')
    for item in items:
        append_line(ledger,{'task_id':'T-0171','head_sha':commit,'item':item,'status':'PASS','reason_code':'',
            'artifact_sha256':artifact,'signer_role':signer},kp)
    data=ledger.read_bytes()
    obj={'schema':SNAPSHOT_SCHEMA,
        'pipeline':{'pipeline_id':'pipe-u9','state':'DRAFT_UP','entered_at_ms':1795953990000,'build_task':'T-0171','script_sha256':hashlib.sha256((Path(__file__).parent/'run_e2e.py').read_bytes()).hexdigest()},
        'tasks':{'T-0171':{'status':'DONE','for':'AG-MAIN','script_sha256':hashlib.sha256((Path(__file__).parent/'run_e2e.py').read_bytes()).hexdigest()}},
        'pr':{'number':999,'is_draft':True,'head_sha':commit,'base_sha':commit,'merged':False},
        'refs':{'refs/heads/main':commit},
        'ledger':{'text':data.decode('utf-8'),'expected_len':len(data.splitlines()),'expected_tip':tip_hash(data)},
        'evidence':{'author_manifest':'present','reproducer_manifest':None},
        'review':{'verdict':None,'verdict_head':None,'blocking_note_ids':[]},
        'fix':None,'consumed_con_word_ids':[],'now_ms':1795954000000,'round_n':0,'hops_taken':1,
        'trusted_key_ids':[kid],'log_head':log_head}
    snapshot_from_dict(obj)
    path=out/'advance-snapshot.json'; path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    return path,kid

def advance_step_passed(exit_code,result):
    return (exit_code==0 and result.get('kind')=='HOP' and result.get('to_state')=='SANITY_OK'
            and result.get('verdict')=='ACCEPT' and result.get('executes') is False)

def advance_run(repo,env,out,commit,log,fixture,log_head):
    snap,kid=advance_snapshot(out,commit,log_head)
    rc,so,se=run([sys.executable,'-m','qorhub_advance','next','--snapshot',str(snap),'--log',str(log),'--repo',str(fixture),
        '--trusted-key',kid],repo,env)
    try: result=json.loads(so)
    except Exception: result={}
    ok=advance_step_passed(rc,result)
    return rc,so,se,result,ok
