#!/usr/bin/env python3
"""Offline QorHub v2 integration run: one v0.6 log, real fixture commits."""
from __future__ import annotations
import argparse,json,os,sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
if str(HERE) not in sys.path: sys.path.insert(0,str(HERE))
from runtime import PACKAGES,setup_sys_path,package_env,load_contracts,copy_fixture,ensure_contracts_file
setup_sys_path(HERE.parents[1])
from v06log import load_ce,init_log,append_contract_pin,hop_body,append_hop
import steps

def _advance_step_passed(exit_code,result):
    return steps.advance_step_passed(exit_code,result)

SHARED_REPORT_FIELDS=['checks_not_run','exit_code','first_bad_seq','hold_details','limits','log_head','mode','optional_checks','reject','rule_set_version','tasks','verdict','versions_seen','webauthn_assertions']
ALLOWED_REPORT_DIFFS={'checker.name','allow_legacy_schema_flag','inputs_sha256','rule_registry_sha256'}

def reports_match_allowlist(pyrep,jsrep):
    missing=[k for k in SHARED_REPORT_FIELDS if k not in pyrep or k not in jsrep]
    if missing: return False,missing
    def jb(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
    if any(jb(pyrep[k])!=jb(jsrep[k]) for k in SHARED_REPORT_FIELDS): return False,[]
    a=dict(pyrep); b=dict(jsrep)
    for k in ('allow_legacy_schema_flag','inputs_sha256','rule_registry_sha256'):
        a.pop(k,None); b.pop(k,None)
    ca=dict(a.get('checker') or {}); cb=dict(b.get('checker') or {})
    ca.pop('name',None); cb.pop('name',None); a['checker']=ca; b['checker']=cb
    return jb(a)==jb(b),[]

def _run_happy(out,repo,tamper_fixture=False):
    setup_sys_path(repo); env=package_env(repo); ce=load_ce(repo); contracts=load_contracts(repo)
    fixture,commit=copy_fixture(out,repo,tamper_fixture)
    log=out/'hub-log.jsonl'; pin,head=init_log(log,ce)
    res=append_contract_pin(log,head,ce,contracts,commit,fixture); head=res['head']
    hops=[]; failures=[]; halted=False
    def add(pkg,role,outdata,rc,consumed,emitted,extra_ok=True):
        nonlocal head,halted
        inp=head
        if halted:
            failures.append(pkg)
            return {'package':pkg,'status':'FAIL','verdict':'NOT_RUN_AFTER_FAILURE','input_head':inp,'commit_head':commit,'exit_code':rc}
        body=hop_body(pkg,contracts[pkg],inp,commit,consumed,emitted,outdata,rc)
        r=append_hop(log,head,ce,body,role,len(hops)+2,fixture); head=r['head']; hops.append(body)
        ok=body['verdict']=='ACCEPT' and extra_ok
        if not ok:
            failures.append(pkg); halted=True
        return {'package':pkg,'status':'PASS' if ok else 'FAIL','verdict':body['verdict'],'input_head':inp,'commit_head':commit,'exit_code':rc}
    rows=[]
    rows.append(add('qorhub-write','RUNNER',log.read_bytes(),0,None,'qorhub.log.v0.6'))
    rc,so,se=steps.harness_run(repo,env); rows.append(add('hub-harness','RUNNER',so.encode(),rc,None,'qorhub.harness.v0'))
    rep=out/'checker-report.json'; rc,so,se,pyrep=steps.checker_run(repo,env,log,pin,fixture,rep)
    rows.append(add('qorhub-replay','RUNNER',rep.read_bytes() if rep.exists() else so.encode(),rc,'qorhub.log.v0.6','qorhub.replay.report.v0',rc==0 and pyrep.get('verdict')=='ACCEPT'))
    log_head=head
    rc,so,se,adv,advok=steps.advance_run(repo,env,out,commit,log,fixture,log_head)
    rows.append(add('qorhub-advance','RUNNER',so.encode(),rc,'qorhub.log.v0.6','qorhub.advance.result.v0',advok and _advance_step_passed(rc,adv)))
    # Required extra checker validation of the advance hop itself (T-0194 R3).
    advrep=out/'advance-hop-check.json'; arc,aso,ase,adata=steps.checker_run(repo,env,log,pin,fixture,advrep)
    if not (arc==0 and adata.get('verdict')=='ACCEPT'): failures.append('advance-hop-check')
    rc,so,se=steps.loop_run(repo,env,log,pin,fixture); rows.append(add('qorhub-loop','RUNNER',so.encode(),rc,'qorhub.log.v0.6','qorhub.hop.v0'))
    rc,so,se,rrep=steps.reel_native(log,pin,fixture); rows.append(add('qorhub-reel','RUNNER',so.encode() or se.encode(),rc,'qorhub.log.v0.6',None,rc==0))
    cfile=out/'ui-contracts.json'; cdig=ensure_contracts_file(cfile,contracts,log)
    rc,so,se=steps.ui_run(repo,env,log,pin,cfile); jsraw=so.encode(); rows.append(add('qorhub-ui','RUNNER',jsraw,rc,'qorhub.log.v0.6',None,rc==0))
    rc,so,se=steps.runner_run(repo,env,log); rows.append(add('qorhub-runner','RUNNER',so.encode(),rc,'qorhub.log.v0.6','qorhub.runner.log_scan.v0'))
    rc,so,se=steps.tools_run(repo,env,log); rows.append(add('agent-hub-tools','RUNNER',so.encode(),rc,'qorhub.log.v0.6','qorhub.tools.log_fingerprint.v0'))
    final=out/'final-python.json'; frc,fso,fse,pyfinal=steps.checker_run(repo,env,log,pin,fixture,final)
    uirc,uiso,uier=steps.ui_run(repo,env,log,pin,cfile)
    (out/'final-js.json').write_text(uiso,encoding='utf-8')
    try: jsfinal=json.loads(uiso)
    except Exception: jsfinal={}
    parity,missing=reports_match_allowlist(pyfinal,jsfinal)
    return {'log':log,'pin':pin,'fixture':fixture,'commit':commit,'hops':hops,'steps':rows,'failures':failures,
        'python_report':pyfinal,'js_report':jsfinal,'parity':parity,'parity_missing':missing,'final_rc':frc,
        'contracts':contracts,'contracts_digest':cdig,'contracts_file':cfile,'advance_result':adv}

def main(argv=None):
    ap=argparse.ArgumentParser(); ap.add_argument('--out',required=True); ap.add_argument('--repo',default=str(HERE.parents[1]))
    a=ap.parse_args(argv); out=Path(a.out); repo=Path(a.repo).resolve()
    if out.is_symlink() or (out.exists() and any(out.iterdir())):
        print('--out must be a non-symlinked empty directory',file=sys.stderr); return 2
    out.mkdir(parents=True,exist_ok=True)
    try:
        res=_run_happy(out,repo)
        interface_ok=res['final_rc']==0 and res['python_report'].get('verdict')=='ACCEPT'
        spine_ok=all(x['commit_head']==res['commit'] and x['input_head'] and not x['input_head'].startswith('0:000') for x in res['steps'])
        overall=interface_ok and res['parity'] and spine_ok and not res['failures']
        import tampers
        setup_sys_path(repo); env=package_env(repo); ce=load_ce(repo)
        tamper_rows=tampers.run_tamper_cases(res,out,repo,env,ce)
        overall=overall and all(x['status']=='PASS' for x in tamper_rows)
        data={'schema':'qorhub.e2e.v2','overall':'PASS' if overall else 'FAIL','packages_covered':9,
            'steps':res['steps'],'tampered_cases':tamper_rows,'fingerprints':{'match':res['parity']},
            'interface_accept':interface_ok,'parity_missing':res['parity_missing'],'fixture_commit':res['commit'],
            'what_this_does_not_test':['M12 was completed on MyTurn in T-0206 at 44ad177','advance snapshot base_sha equals head_sha because the fixture has one commit','advance uses synthetic PR number 999','sanity ledger items are runner-written and example-key signed','pipeline state starts fixed at DRAFT_UP','runner/tools/UI hop verdicts are exit-code mappings; semantic acceptance comes from U2']}
        (out/'e2e-summary.json').write_text(json.dumps(data,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        (out/'e2e-summary.md').write_text('# QorHub e2e v2\n\nOverall: '+data['overall']+'\n\n## What this does not test\n- M12 completed on MyTurn in T-0206 at 44ad177.\n',encoding='utf-8')
        print(json.dumps(data,sort_keys=True))
        return 0 if overall else 1
    except Exception as exc:
        err={'overall':'ERROR','error':type(exc).__name__+': '+str(exc)}
        (out/'e2e-summary.json').write_text(json.dumps(err,indent=2)+'\n',encoding='utf-8')
        print(err['error'],file=sys.stderr); return 1
if __name__=='__main__': raise SystemExit(main())
