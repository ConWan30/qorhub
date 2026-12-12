"""v0.6 writer-log construction helpers for offline adapter transcripts."""
from __future__ import annotations
import base64, hashlib, importlib.util, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from qorhub_replay.strict_json import jcs_bytes, sha256_hex
from qorhub_write.writer import ConfirmPinError, append_entry
from qorhub_contract.constants import CONTRACT_PIN_SCHEMA, HOP_SCHEMA, LOG_SCHEMA_V06

def load_ce(repo: Path):
    p = repo / 'ideas/agent-hub-v0.4/check_examples.py'
    spec = importlib.util.spec_from_file_location('e2e_ce', p)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

class ExampleKeys:
    def __init__(self, ce): self.ce = ce
    def key_id(self, role): return self.ce.key_id(role)
    def sign(self, role, msg): return Ed25519PrivateKey.from_private_bytes(self.ce.seed(role)).sign(msg)

def canonical_body(kind, fields):
    if kind == 'trust_root':
        fields['owner_credentials'][0]['credential_id'] = 'EXAMPLE-CRED-w'
    return fields

def _b64(x): return base64.urlsafe_b64encode(x).rstrip(b'=').decode('ascii')

def contract_pin_body(root_entry, contracts, commit_head, ce):
    roles = [
        ('BROKER','BROKER'),('RUNNER','RUNNER'),('BUILDER-B','BUILDER'),
        ('REVIEWER-A','REVIEWER'),('SPEC-A','TEST_AUTHOR'),('MANAGER','MANAGER')]
    rows=[]
    for pkg in sorted(contracts):
        c=contracts[pkg]
        rows.append({'package':pkg,'contract_sha256':sha256_hex(jcs_bytes(c)),
            'tree_sha':c['tree_sha'],'vectors_digest':c['vectors_digest'],
            'roles':[{'role':r,'class':cl,'key_id':ce.key_id(r)} for r,cl in roles]})
    fields={'schema':CONTRACT_PIN_SCHEMA,'trust_root_sha256':sha256_hex(jcs_bytes(root_entry)),
        'commit_head':commit_head,'nonce':'0123456789abcdef'*2,'valid_until_ms':1795969990000,'contracts':rows}
    digest=sha256_hex(jcs_bytes(fields)); raw=bytes.fromhex(digest)
    cdj=json.dumps({'type':'webauthn.get','challenge':_b64(raw),'origin':ce.ORIGIN},separators=(',',':')).encode()
    ad=hashlib.sha256(ce.RP.encode()).digest()+b'\x05'+(1).to_bytes(4,'big')
    sig=ce.ed_sign(ce.OWNER_SEED,ad+hashlib.sha256(cdj).digest())
    return {'fields':fields,'fields_digest':digest,'webauthn':{'credential_id':'EXAMPLE-CRED-w','alg':-8,
        'authenticator_data':_b64(ad),'client_data_json':_b64(cdj),'signature':_b64(sig)}}

def init_log(path: Path, ce):
    ce_specs=ce.specs(); body=canonical_body('trust_root',ce_specs[0][4]([]))
    args=dict(role='BROKER',entry_type='trust_root',task_id='T-0187',body=body,key_provider=ExampleKeys(ce),
        ts_ms=ce_specs[0][3],idempotency_key='0'*64,allow_example_keys=True,schema_version=LOG_SCHEMA_V06)
    try: append_entry(path,**args)
    except ConfirmPinError as exc: pin=exc.candidate_pin
    res=append_entry(path,confirm_pin=pin,**args)
    return pin,res['head']

def append_contract_pin(path,head,ce,contracts,commit,repo_root):
    from qorhub_replay.strict_json import parse_strict_json_bytes
    root=parse_strict_json_bytes(path.read_bytes().splitlines()[0])
    body=contract_pin_body(root,contracts,commit,ce)
    return append_entry(path,role='BROKER',entry_type='contract_pin',task_id='T-0187',body=body,
        key_provider=ExampleKeys(ce),ts_ms=1795950000100,idempotency_key='1'*64,require_head=head,
        allow_example_keys=True,repo_root=repo_root)

def hop_body(pkg,contract,input_head,commit,consumed,emitted,outdata,exit_code):
    verdict={int(k):v for k,v in contract['verdict_map'].items()}.get(exit_code,'ERROR')
    return {'schema':HOP_SCHEMA,'package':pkg,'contract_sha256':sha256_hex(jcs_bytes(contract)),
        'input_head':input_head,'commit_head':commit,'consumed_schema':consumed,'emitted_schema':emitted,
        'byte_rule':contract['byte_rule'],'key_id_format':contract['key_id_format'],
        'output_digest':sha256_hex(outdata),'exit_code':exit_code,'verdict':verdict,
        'vectors_digest':contract['vectors_digest']}

def append_hop(path,head,ce,body,role,seq,repo_root):
    return append_entry(path,role=role,entry_type='hop',task_id='T-0187',body=body,
        key_provider=ExampleKeys(ce),ts_ms=1795950000200+seq*100,idempotency_key=f'{seq:064x}',
        require_head=head,allow_example_keys=True,repo_root=repo_root)
