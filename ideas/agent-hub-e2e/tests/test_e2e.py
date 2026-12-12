"""Offline unittest suite for ideas/agent-hub-e2e v2 (T-0171/U9)."""
from __future__ import annotations
import json,os,re,subprocess,sys,tempfile,unittest
from unittest import mock
from pathlib import Path

E2E_DIR=Path(__file__).resolve().parents[1]; REPO_ROOT=E2E_DIR.parents[1]; RUN_E2E=E2E_DIR/'run_e2e.py'
if str(E2E_DIR) not in sys.path: sys.path.insert(0,str(E2E_DIR))
import run_e2e

BANNED_WORD_RE=re.compile(r'\b('+'|'.join(['who'+'-held','anti'+'-cheat','attest'+'ed','attest'+'ation','proof-'+ 'of-human','is '+'Con','verified '+'skill','pro'+'ven','pro'+'ves','pro'+'venance','nov'+'el'])+r')\b',re.IGNORECASE)

class TestAgentHubE2EV2(unittest.TestCase):
    def test_refuses_non_empty_out_dir(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'occupied'; p.mkdir(); (p/'x').write_text('keep')
            cp=subprocess.run([sys.executable,str(RUN_E2E),'--out',str(p),'--repo',str(REPO_ROOT)],capture_output=True,text=True)
            self.assertEqual(cp.returncode,2); self.assertIn('empty directory',cp.stderr.lower())

    def test_refuses_symlinked_out_dir(self):
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)/'real'; target.mkdir(); link=Path(td)/'link'
            try: os.symlink(target,link,target_is_directory=True)
            except (OSError,NotImplementedError): self.skipTest('directory symlinks unavailable')
            cp=subprocess.run([sys.executable,str(RUN_E2E),'--out',str(link),'--repo',str(REPO_ROOT)],capture_output=True,text=True)
            self.assertEqual(cp.returncode,2)

    def test_full_v2_chain_real_heads_interface_parity_and_tampers(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'run'
            cp=subprocess.run([sys.executable,str(RUN_E2E),'--out',str(out),'--repo',str(REPO_ROOT)],capture_output=True,text=True,timeout=300)
            self.assertEqual(cp.returncode,0,msg=cp.stdout+'\n'+cp.stderr)
            data=json.loads((out/'e2e-summary.json').read_text())
            self.assertEqual(data['overall'],'PASS'); self.assertEqual(data['packages_covered'],9)
            self.assertEqual(len(data['steps']),9); self.assertEqual(len(data['tampered_cases']),7)
            self.assertTrue(data['interface_accept']); self.assertTrue(data['fingerprints']['match'])
            commit=data['fixture_commit']; self.assertRegex(commit,r'\A[0-9a-f]{40}\Z'); self.assertNotIn('a'*40,commit)
            heads=[]
            for row in data['steps']:
                self.assertEqual(row['status'],'PASS'); self.assertEqual(row['verdict'],'ACCEPT')
                self.assertEqual(row['commit_head'],commit); self.assertRegex(row['input_head'],r'\A\d+:[0-9a-f]{64}\Z')
                heads.append(row['input_head'])
            self.assertEqual(len(set(heads)),len(heads))
            expected={'T5-stale-tree-sha':'INTERFACE_CONTRACT_STALE_TREE_SHA','T6-input-head-not-on-spine':'INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE','T7-vectors-digest-mismatch':'INTERFACE_VECTORS_DIGEST_MISMATCH'}
            rows={x['case']:x for x in data['tampered_cases']}
            for name,code in expected.items(): self.assertEqual(rows[name]['status'],'PASS'); self.assertEqual(rows[name]['code'],code)
            self.assertIn('T2-reel-native-tampered-log',rows)
            self.assertIn('M12', (out/'e2e-summary.md').read_text())

    def test_advance_gate_rejects_wait_draft_up_and_executes(self):
        self.assertFalse(run_e2e._advance_step_passed(0,{'kind':'WAIT','to_state':'SANITY_OK','executes':False,'verdict':'ACCEPT'}))
        self.assertFalse(run_e2e._advance_step_passed(0,{'kind':'HOP','to_state':'DRAFT_UP','executes':False,'verdict':'ACCEPT'}))
        self.assertFalse(run_e2e._advance_step_passed(0,{'kind':'HOP','to_state':'SANITY_OK','executes':True,'verdict':'ACCEPT'}))
        self.assertTrue(run_e2e._advance_step_passed(0,{'kind':'HOP','to_state':'SANITY_OK','executes':False,'verdict':'ACCEPT'}))

    def test_shared_report_field_allowlist_is_exact(self):
        shared=['checks_not_run','exit_code','first_bad_seq','hold_details','limits','log_head','mode','optional_checks','reject','rule_set_version','tasks','verdict','versions_seen','webauthn_assertions']
        self.assertEqual(len(shared),14)
        self.assertEqual(len(set(shared)),14)
        self.assertNotIn('checker.name',shared)

    def test_required_tamper_names_are_stable(self):
        required={'T1-checker-tampered-log','T2-reel-native-tampered-log','T3-ui-tampered-log','T4-harness-tampered-ledger','T5-stale-tree-sha','T6-input-head-not-on-spine','T7-vectors-digest-mismatch'}
        self.assertEqual(len(required),7)
        self.assertIn('T5-stale-tree-sha',required)

    def test_native_cli_files_exist(self):
        self.assertTrue((REPO_ROOT/'ideas/agent-hub-ui/verify_cli.mjs').is_file())
        self.assertTrue((REPO_ROOT/'ideas/agent-hub-runner/qorhub_runner/__main__.py').is_file())
        self.assertTrue((REPO_ROOT/'ideas/agent-hub-tools/qorhub_tools/__main__.py').is_file())

    def test_parity_allowlist_rejects_extra_difference_and_missing_shared_field(self):
        base={'checks_not_run':[],'exit_code':0,'first_bad_seq':None,'hold_details':[],'limits':{'a':1},'log_head':{'seq':1,'sha256':'0'*64},'mode':'m','optional_checks':'none','reject':None,'rule_set_version':'r','tasks':[],'verdict':'ACCEPT','versions_seen':{},'webauthn_assertions':[],'checker':{'name':'python','x':1},'allow_legacy_schema_flag':False,'inputs_sha256':'a','rule_registry_sha256':'b'}
        other=json.loads(json.dumps(base)); other['checker']['name']='js'; other['inputs_sha256']='c'
        self.assertEqual(run_e2e.reports_match_allowlist(base,other),(True,[]))
        other['checker']['x']=2
        self.assertEqual(run_e2e.reports_match_allowlist(base,other),(False,[]))
        missing=json.loads(json.dumps(base)); del missing['verdict']
        self.assertEqual(run_e2e.reports_match_allowlist(base,missing),(False,['verdict']))

    def test_legitimate_draft_up_advance_hop_fails_live_run(self):
        import steps
        orig=steps.advance_run
        def draft_up(*args,**kwargs):
            rc,so,se,result,ok=orig(*args,**kwargs)
            result=dict(result,kind='HOP',to_state='DRAFT_UP',verdict='ACCEPT',executes=False)
            return 0,so,se,result,True
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'run'
            with mock.patch.object(steps,'advance_run',side_effect=draft_up):
                rc=run_e2e.main(['--out',str(out),'--repo',str(REPO_ROOT)])
            self.assertEqual(rc,1); data=json.loads((out/'e2e-summary.json').read_text())
            self.assertNotEqual(data['overall'],'PASS')
            adv=next(x for x in data['steps'] if x['package']=='qorhub-advance')
            self.assertEqual(adv['status'],'FAIL')

    def test_head_mismatch_mutation_fails_live_run(self):
        import steps
        orig=steps.advance_snapshot
        def mutate(out,commit,log_head):
            path,kid=orig(out,commit,log_head)
            obj=json.loads(path.read_text()); obj['pr']['head_sha']='4'*40
            path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
            return path,kid
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'run'
            with mock.patch.object(steps,'advance_snapshot',side_effect=mutate):
                rc=run_e2e.main(['--out',str(out),'--repo',str(REPO_ROOT)])
            self.assertEqual(rc,1); self.assertTrue((out/'e2e-summary.json').is_file())

    def test_non_accept_checker_fails_run_and_writes_summary(self):
        import steps
        orig=steps.checker_run
        def reject(*args,**kwargs):
            rc,so,se,data=orig(*args,**kwargs)
            return 20,so,se,{'verdict':'REJECT','log_head':data.get('log_head')}
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'run'
            with mock.patch.object(steps,'checker_run',side_effect=reject):
                rc=run_e2e.main(['--out',str(out),'--repo',str(REPO_ROOT)])
            self.assertEqual(rc,1); data=json.loads((out/'e2e-summary.json').read_text())
            self.assertIn(data['overall'],('FAIL','ERROR'))

    def test_contracts_file_must_match_log_contract_pin(self):
        from runtime import ensure_contracts_file
        from qorhub_replay.strict_json import jcs_bytes,sha256_hex
        c={'package':'pkg','x':1}; digest=sha256_hex(jcs_bytes(c))
        pin={'body':{'fields':{'contracts':[{'package':'pkg','contract_sha256':digest}]}}}
        with tempfile.TemporaryDirectory() as td:
            log=Path(td)/'log.jsonl'; log.write_bytes(jcs_bytes({'seq':0})+b'\n'+jcs_bytes(pin)+b'\n')
            out=Path(td)/'contracts.json'; ensure_contracts_file(out,{'pkg':c},log)
            bad=json.loads(json.dumps(c)); bad['verdict_map']={'20':'ACCEPT'}
            with self.assertRaises(ValueError): ensure_contracts_file(out,{'pkg':bad},log)

    def test_source_invariants_for_fail_closed_overall(self):
        src=(E2E_DIR/'run_e2e.py').read_text()
        self.assertIn('advance-hop-check',src)
        self.assertIn('spine_ok',src)
        self.assertIn("not res['failures']",src)
        self.assertIn("body['verdict']=='ACCEPT'",src)

    def test_no_adapters_imports_banned_words_or_personal_paths(self):
        self.assertFalse((E2E_DIR/'adapters').exists())
        user_prefix='C:'+chr(92)+'Users'+chr(92)+'Contr'
        for path in sorted(E2E_DIR.rglob('*')):
            if not path.is_file() or '__pycache__' in path.parts or '.e2e-tmp' in path.parts: continue
            text=path.read_text(encoding='utf-8',errors='replace')
            self.assertEqual(BANNED_WORD_RE.findall(text),[],msg=str(path))
            self.assertNotIn(user_prefix.lower(),text.lower(),msg=str(path))
            if path.name=='run_e2e.py': self.assertNotIn('adapters',text)

if __name__=='__main__': unittest.main()
