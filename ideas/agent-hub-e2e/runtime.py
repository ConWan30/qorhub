"""Runtime helpers for the offline integration run."""
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, sys
from pathlib import Path

PACKAGES=[('agent-hub-writer','qorhub-write'),('hub-harness','hub-harness'),('agent-hub-checker','qorhub-replay'),
('agent-hub-advance','qorhub-advance'),('agent-hub-loop','qorhub-loop'),('agent-hub-reel','qorhub-reel'),
('agent-hub-ui','qorhub-ui'),('agent-hub-runner','qorhub-runner'),('agent-hub-tools','agent-hub-tools')]

def setup_sys_path(repo):
    for p in [repo/'ideas/agent-hub-contract',repo/'ideas/agent-hub-writer',repo/'ideas/agent-hub-checker',
              repo/'ideas/agent-hub-advance',repo/'ideas/agent-hub-loop',repo/'ideas/agent-hub-reel',
              repo/'ideas/agent-hub-runner',repo/'ideas/agent-hub-tools',repo/'ideas/hub-harness']:
        s=str(p)
        if s not in sys.path: sys.path.insert(0,s)

def package_env(repo):
    e=dict(os.environ); parts=[str(repo/'ideas'/x) for x,_ in PACKAGES]+[str(repo/'ideas/agent-hub-contract')]
    e['PYTHONPATH']=os.pathsep.join(parts); e['PYTHONIOENCODING']='utf-8'; return e

def run(args,cwd,env,timeout=120):
    p=subprocess.run(args,cwd=cwd,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=timeout)
    return p.returncode,p.stdout,p.stderr

def load_contracts(repo):
    contracts={}
    for folder,pkg in PACKAGES:
        contracts[pkg]=json.loads((repo/'ideas'/folder/'contract.json').read_text(encoding='utf-8'))
    return contracts

def copy_fixture(out,repo,tamper=False):
    root=out/'fixture_repo'; (root/'ideas').mkdir(parents=True)
    ignore=shutil.ignore_patterns('__pycache__')
    for folder,_ in PACKAGES: shutil.copytree(repo/'ideas'/folder,root/'ideas'/folder,ignore=ignore)
    shutil.copytree(repo/'ideas/agent-hub-contract',root/'ideas/agent-hub-contract',ignore=ignore)
    if tamper: (root/'ideas/agent-hub-tools/qorhub_tools/jcs.py').write_bytes(b'# stale tree mutation\n')
    env=dict(os.environ,GIT_AUTHOR_NAME='ConWan30',GIT_AUTHOR_EMAIL='218774523+ConWan30@users.noreply.github.com',
        GIT_COMMITTER_NAME='ConWan30',GIT_COMMITTER_EMAIL='218774523+ConWan30@users.noreply.github.com',
        GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM='1')
    def git(*a): subprocess.run(['git','-C',str(root)]+list(a),check=True,env=env,stdout=subprocess.DEVNULL)
    subprocess.run(['git','init','-q','-b','main'],cwd=root,check=True,env=env)
    git('config','core.autocrlf','false'); git('add','ideas'); git('commit','-q','-m','fixture')
    commit=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True,env=env).strip()
    return root,commit

def ensure_contracts_file(path,contracts,log_path):
    # Pin the exact semantic contract objects used by the hop bodies before passing them to U6.
    from qorhub_replay.strict_json import jcs_bytes, sha256_hex
    data=json.dumps(contracts,sort_keys=True,separators=(',',':')).encode()
    digest=sha256_hex(jcs_bytes({p:contracts[p] for p in sorted(contracts)}))
    path.write_bytes(data)
    loaded=json.loads(path.read_text(encoding='utf-8'))
    pinned={}
    if True:
        from qorhub_replay.strict_json import parse_strict_json_bytes
        lines=Path(log_path).read_bytes().splitlines()
        pin_entry=parse_strict_json_bytes(lines[1])
        pinned={x['package']:x['contract_sha256'] for x in pin_entry['body']['fields']['contracts']}
    for pkg in sorted(contracts):
        got=sha256_hex(jcs_bytes(loaded[pkg]))
        if got != sha256_hex(jcs_bytes(contracts[pkg])):
            raise ValueError('contracts file contract_sha256 pin mismatch: '+pkg)
        if pinned and got != pinned.get(pkg):
            raise ValueError('contracts file differs from log contract_pin: '+pkg)
    return digest
