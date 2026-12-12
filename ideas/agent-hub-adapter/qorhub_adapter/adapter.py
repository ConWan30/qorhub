"""Convert recorded MCP/A2A transcripts to one checked qorhub.log.v0.6 log."""
from __future__ import annotations
import json,os,shutil,subprocess,sys,tempfile
from pathlib import Path
from qorhub_replay.strict_json import jcs_bytes,sha256_hex
from qorhub_replay.checker import check_log_bytes
from qorhub_contract.tree import compute_tree_sha
from .logbuild import load_ce,init_log,append_contract_pin,hop_body,append_hop
from .transcripts import AdapterError,read_jsonl,mapping,mcp_events,a2a_events

ADAPTER_PACKAGE='qorhub-adapter'
STAGE_PREFIX='.qorhub-adapter-stage-'

def package_dir(): return Path(__file__).resolve().parents[1]

def load_contract():
    return json.loads((package_dir()/'contract.json').read_text(encoding='utf-8'))

def repo_commit(repo_root):
    return subprocess.check_output(['git','-C',str(repo_root),'rev-parse','HEAD'],text=True).strip()

def _same_path(a,b):
    try: return Path(a).resolve()==Path(b).resolve()
    except OSError: return False

def _make_dirs(path):
    """Create ``path`` and any missing parents; return the directories created, outermost first."""
    missing=[]; cur=Path(path)
    while not cur.exists() and cur!=cur.parent:
        missing.append(cur); cur=cur.parent
    created=[]
    for d in reversed(missing):
        d.mkdir(exist_ok=True); created.append(d)
    return created

def _remove_dirs(created):
    """Remove directories made by _make_dirs when no log was published; non-empty ones stay."""
    for d in reversed(created):
        try: d.rmdir()
        except OSError: pass

def check_role_mapping(event,ce):
    if event['key_id'] != ce.key_id(event['role']):
        raise AdapterError('ADAPTER_ROLE_KEY_MISMATCH',event['name']+' role/key mapping mismatch')

def convert(protocol,transcript_path,mapping_path,out_log,repo_root,package_root=None):
    package_root=Path(package_root) if package_root else package_dir()
    out_log=Path(out_log)
    if _same_path(out_log,transcript_path) or _same_path(out_log,mapping_path):
        raise AdapterError('ADAPTER_OUTPUT_INPUT_COLLISION','out-log must not overwrite an input file')
    # A previous output is stale as soon as a new conversion starts. Remove it before
    # validation, stage the new log next to --out-log (same filesystem, so the final
    # os.replace never crosses a device), and publish only after ACCEPT.
    if out_log.exists(): out_log.unlink()
    ce=load_ce(Path(repo_root)); rows=read_jsonl(transcript_path); table=mapping(mapping_path)
    events=mcp_events(rows,table) if protocol=='mcp' else a2a_events(rows,table)
    for ev in events: check_role_mapping(ev,ce)
    contracts={ADAPTER_PACKAGE:load_contract()}; commit=repo_commit(repo_root)
    created=_make_dirs(out_log.parent); published=False
    try:
        with tempfile.TemporaryDirectory(dir=out_log.parent,prefix=STAGE_PREFIX) as stage_td:
            staged=Path(stage_td)/'hub-log.jsonl'
            pin,head=init_log(staged,ce)
            res=append_contract_pin(staged,head,ce,contracts,commit,None); head=res['head']
            for idx,ev in enumerate(events,2):
                payload=jcs_bytes(ev['payload'])
                body=hop_body(ADAPTER_PACKAGE,contracts[ADAPTER_PACKAGE],head,commit,None,'qorhub.log.v0.6',payload,0)
                r=append_hop(staged,head,ce,body,ev['role'],idx,None); head=r['head']
            with tempfile.TemporaryDirectory() as clean_td:
                clean=Path(clean_td)/'pkg'; shutil.copytree(package_root,clean,ignore=shutil.ignore_patterns('__pycache__'))
                tree=compute_tree_sha(clean)
                report,code=check_log_bytes(staged.read_bytes(),trust_root_pin=pin,mode='v0.5-canonical',optional_checks='none',repo_root=Path(repo_root),contracts=contracts,tree_manifests={ADAPTER_PACKAGE:tree})
            accepted=report.get('verdict')=='ACCEPT' and code==0
            if accepted:
                os.replace(staged,out_log); published=True
    finally:
        if not published: _remove_dirs(created)
    return {'schema':'qorhub.adapter.result.v0','protocol':protocol,'events':len(events),'log':str(out_log) if accepted else None,'log_head':head if accepted else None,'verdict':report.get('verdict'),'exit_code':code,'checker_report':report}

def main(argv=None):
    import argparse
    ap=argparse.ArgumentParser(prog='qorhub_adapter')
    ap.add_argument('protocol',choices=('mcp','a2a')); ap.add_argument('--transcript',required=True); ap.add_argument('--mapping',required=True); ap.add_argument('--out-log',required=True); ap.add_argument('--repo-root',required=True)
    a=ap.parse_args(argv)
    try: res=convert(a.protocol,a.transcript,a.mapping,a.out_log,a.repo_root)
    except AdapterError as exc:
        print(json.dumps({'schema':'qorhub.adapter.result.v0','verdict':'REFUSE','exit_code':20,'code':exc.code,'message':str(exc)},sort_keys=True)); return 20
    except Exception as exc:
        print(json.dumps({'schema':'qorhub.adapter.result.v0','verdict':'ERROR','exit_code':20,'code':'ADAPTER_INTERNAL_ERROR','message':type(exc).__name__},sort_keys=True)); return 20
    print(json.dumps({k:v for k,v in res.items() if k!='checker_report'},sort_keys=True,separators=(',',':')))
    return 0 if res['verdict']=='ACCEPT' and res['exit_code']==0 else int(res['exit_code'] or 20)
