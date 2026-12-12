from __future__ import annotations
import io,json,os,re,shutil,subprocess,sys,tempfile,unittest
from contextlib import redirect_stdout
from unittest import mock
from pathlib import Path

PKG=Path(__file__).resolve().parents[1]; REPO=PKG.parents[1]; FIX=PKG/'tests/fixtures'
for _x in ['agent-hub-adapter','agent-hub-contract','agent-hub-writer','agent-hub-checker']:
    _p=str(REPO/'ideas'/_x)
    if _p not in sys.path: sys.path.insert(0,_p)

def env():
    e=dict(os.environ); parts=[str(REPO/'ideas'/x) for x in ['agent-hub-adapter','agent-hub-contract','agent-hub-writer','agent-hub-checker']]
    e['PYTHONPATH']=os.pathsep.join(parts); e['PYTHONIOENCODING']='utf-8'; e['PYTHONDONTWRITEBYTECODE']='1'; return e

def run_cli(*args):
    return subprocess.run([sys.executable,'-m','qorhub_adapter',*args],cwd=REPO,env=env(),capture_output=True,text=True,timeout=60)

class AdapterTests(unittest.TestCase):
    def convert(self,protocol,fixture,mapfile='mapping.json'):
        td=tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        log=Path(td.name)/'hub.jsonl'
        cp=run_cli(protocol,'--transcript',str(FIX/fixture),'--mapping',str(FIX/mapfile),'--out-log',str(log),'--repo-root',str(REPO))
        return cp,json.loads(cp.stdout) if cp.stdout.strip() else {},log

    def write_jsonl(self,path,rows):
        nl=chr(10)
        path.write_text(''.join(json.dumps(x,separators=(',',':'))+nl for x in rows),encoding='utf-8',newline=nl)

    def mapping_file(self,path,mutate=None):
        obj=json.loads((FIX/'mapping.json').read_text())
        if mutate: mutate(obj)
        nl=chr(10)
        path.write_text(json.dumps(obj,sort_keys=True)+nl,encoding='utf-8',newline=nl)
        return path

    def run_inline(self,transcript,mapping=None,out=None,protocol='mcp'):
        cp=run_cli(protocol,'--transcript',str(transcript),'--mapping',str(mapping or FIX/'mapping.json'),'--out-log',str(out),'--repo-root',str(REPO))
        return cp,json.loads(cp.stdout) if cp.stdout.strip() else {}

    def test_mcp_accept_transcript_reaches_interface_accept(self):
        cp,out,log=self.convert('mcp','mcp-accept.jsonl')
        self.assertEqual(cp.returncode,0,cp.stderr+cp.stdout); self.assertEqual(out['verdict'],'ACCEPT'); self.assertEqual(out['exit_code'],0); self.assertEqual(out['events'],1)
        text=log.read_text(); self.assertIn('"entry_type":"contract_pin"',text); self.assertIn('"package":"qorhub-adapter"',text)

    def test_a2a_accept_transcript_reaches_interface_accept(self):
        cp,out,log=self.convert('a2a','a2a-accept.jsonl')
        self.assertEqual(cp.returncode,0,cp.stderr+cp.stdout); self.assertEqual(out['verdict'],'ACCEPT'); self.assertEqual(out['events'],3)

    def test_negative_transcripts_exact_codes(self):
        cases=[
        ('mcp','mcp-missing-result.jsonl','ADAPTER_MISSING_RESULT'),
        ('mcp','mcp-reordered-id.jsonl','ADAPTER_RESULT_ORDER'),
        ('mcp','mcp-unmapped-tool.jsonl','ADAPTER_UNMAPPED_TOOL'),
        ('mcp','mcp-duplicate-id.jsonl','ADAPTER_DUPLICATE_ID'),
        ('mcp','mcp-unsupported-method.jsonl','ADAPTER_METHOD_UNSUPPORTED'),
        ('mcp','mcp-tool-error.jsonl','ADAPTER_TOOL_ERROR'),
        ('mcp','mcp-tool-missing.jsonl','ADAPTER_TOOL_MISSING'),
        ('a2a','a2a-duplicate-send.jsonl','ADAPTER_A2A_DUPLICATE_TASK'),
        ('a2a','a2a-status-before-send.jsonl','ADAPTER_A2A_ORDER'),
        ('a2a','a2a-unknown-type.jsonl','ADAPTER_A2A_TYPE_UNKNOWN'),
        ('a2a','a2a-missing-task.jsonl','ADAPTER_A2A_TASK_MISSING')]
        for protocol,fixture,code in cases:
            with self.subTest(code=code):
                cp,out,_=self.convert(protocol,fixture)
                self.assertEqual(cp.returncode,20); self.assertEqual(out['verdict'],'REFUSE'); self.assertEqual(out['code'],code)

    def test_role_key_mismatch_refuses_before_signing(self):
        cp,out,log=self.convert('mcp','mcp-accept.jsonl','mapping-key-mismatch.json')
        self.assertEqual(cp.returncode,20); self.assertEqual(out['code'],'ADAPTER_ROLE_KEY_MISMATCH')
        self.assertFalse(log.exists())

    def test_malformed_json_exact_code(self):
        with tempfile.TemporaryDirectory() as td:
            bad=Path(td)/'bad.jsonl'; bad.write_text('{not json}\n')
            cp=run_cli('mcp','--transcript',str(bad),'--mapping',str(FIX/'mapping.json'),'--out-log',str(Path(td)/'x'),'--repo-root',str(REPO))
            out=json.loads(cp.stdout); self.assertEqual(cp.returncode,20); self.assertEqual(out['code'],'ADAPTER_MALFORMED_JSON')

    def test_failed_run_removes_prior_output_and_collision_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            good=Path(td)/'seed.jsonl'
            cp=run_cli('mcp','--transcript',str(FIX/'mcp-accept.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(good),'--repo-root',str(REPO))
            self.assertEqual(cp.returncode,0,cp.stdout+cp.stderr); self.assertTrue(good.exists())
            cp=run_cli('mcp','--transcript',str(FIX/'mcp-missing-result.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(good),'--repo-root',str(REPO))
            obj=json.loads(cp.stdout)
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_MISSING_RESULT'); self.assertFalse(good.exists())
            before=(FIX/'mcp-accept.jsonl').read_bytes()
            cp=run_cli('mcp','--transcript',str(FIX/'mcp-accept.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(FIX/'mcp-accept.jsonl'),'--repo-root',str(REPO))
            obj=json.loads(cp.stdout)
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_OUTPUT_INPUT_COLLISION')
            self.assertEqual((FIX/'mcp-accept.jsonl').read_bytes(),before)

    def test_strict_jsonrpc_and_type_validation_exact_codes(self):
        req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'read_file','arguments':{'path':'README.md'}}}
        res={'jsonrpc':'2.0','id':1,'result':{'content':[]}}
        cases=[]
        def case(name,mut,code,mut_result=False):
            obj=json.loads(json.dumps(res if mut_result else req))
            mut(obj)
            rows=[req,obj] if mut_result else [obj,res]
            cases.append((name,rows,code))
        case('bad-jsonrpc',lambda x:x.update({'jsonrpc':'1'}),'ADAPTER_JSONRPC_INVALID')
        case('missing-id',lambda x:x.pop('id'),'ADAPTER_ID_MISSING')
        case('list-id',lambda x:x.update({'id':[1]}),'ADAPTER_ID_INVALID')
        case('bool-id',lambda x:x.update({'id':True}),'ADAPTER_ID_INVALID')
        case('params-string',lambda x:x.update({'params':'x'}),'ADAPTER_PARAMS_INVALID')
        case('float-arg',lambda x:x['params']['arguments'].update({'x':1.5}),'ADAPTER_FLOAT_FORBIDDEN')
        case('request-plus-result',lambda x:x.update({'result':{}}),'ADAPTER_MESSAGE_INVALID')
        case('null-result',lambda x:x.update({'result':None}),'ADAPTER_RESULT_INVALID',True)
        case('string-result',lambda x:x.update({'result':'bad'}),'ADAPTER_RESULT_INVALID',True)
        case('bool-result-id',lambda x:x.update({'id':True}),'ADAPTER_ID_INVALID',True)
        for name,rows,code in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                tr=Path(td)/'x.jsonl'; self.write_jsonl(tr,rows); out=Path(td)/'hub.jsonl'
                cp,obj=self.run_inline(tr,out=out)
                self.assertEqual(cp.returncode,20,(name,cp.stdout,cp.stderr)); self.assertEqual(obj['code'],code); self.assertFalse(out.exists())
        with tempfile.TemporaryDirectory() as td:
            tr=Path(td)/'dup.jsonl'
            dup='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unmapped","name":"read_file"}}'
            tr.write_text(dup+chr(10)+json.dumps(res)+chr(10),encoding='utf-8',newline=chr(10))
            cp,obj=self.run_inline(tr,out=Path(td)/'hub')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_DUPLICATE_JSON_KEY')
            empty=Path(td)/'empty.jsonl'; empty.write_text('')
            cp,obj=self.run_inline(empty,out=Path(td)/'hub')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_EMPTY_TRANSCRIPT')

    def test_mapping_validation_and_role_allowlist_exact_codes(self):
        with tempfile.TemporaryDirectory() as td:
            badmap=Path(td)/'map.json'; badmap.write_text('[]'+chr(10),encoding='utf-8',newline=chr(10))
            cp,obj=self.run_inline(FIX/'mcp-accept.jsonl',badmap,Path(td)/'hub')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_MAPPING_INVALID')
            badsection=Path(td)/'badsection.json'; badsection.write_text('{"mcp":[]}'+chr(10),encoding='utf-8',newline=chr(10))
            cp,obj=self.run_inline(FIX/'mcp-accept.jsonl',badsection,Path(td)/'hub2')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_MAPPING_INVALID')
            dupmap=Path(td)/'dupmap.json'; dupmap.write_text('{"mcp":{},"mcp":{}}'+chr(10),encoding='utf-8',newline=chr(10))
            cp,obj=self.run_inline(FIX/'mcp-accept.jsonl',dupmap,Path(td)/'hub3')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_DUPLICATE_JSON_KEY')
            for role in ('OWNER','WORKER','FOO','BUILDER','GATE','BROKER','MANAGER'):
                with self.subTest(role=role):
                    mp=self.mapping_file(Path(td)/(role+'.json'),lambda m,role=role: m['mcp']['read_file'].update({'role':role}))
                    cp,obj=self.run_inline(FIX/'mcp-accept.jsonl',mp,Path(td)/(role+'.out'))
                    self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_ROLE_NOT_ALLOWED'); self.assertNotIn('Traceback',cp.stderr)
            mp=self.mapping_file(Path(td)/'invalid.json',lambda m: m['mcp']['read_file'].update({'key_id':None}))
            cp,obj=self.run_inline(FIX/'mcp-accept.jsonl',mp,Path(td)/'invalid.out')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_ROLE_MAPPING_INVALID')

    def test_operational_role_allowlist_accepts_concrete_builder_role(self):
        from qorhub_adapter.logbuild import load_ce
        ce=load_ce(REPO)
        with tempfile.TemporaryDirectory() as td:
            def mutate(m):
                m['mcp']['read_file'].update({'role':'BUILDER-B','key_id':ce.key_id('BUILDER-B')})
            mp=self.mapping_file(Path(td)/'map.json',mutate)
            cp,obj=self.run_inline(FIX/'mcp-accept.jsonl',mp,Path(td)/'hub')
            self.assertEqual(cp.returncode,0,cp.stdout+cp.stderr); self.assertEqual(obj['verdict'],'ACCEPT')

    def test_a2a_role_key_checked_for_every_message_type(self):
        with tempfile.TemporaryDirectory() as td:
            mp=self.mapping_file(Path(td)/'map.json',lambda m: m['a2a']['task_status'].update({'key_id':'ed25519:'+'0'*64}))
            cp,obj=self.run_inline(FIX/'a2a-accept.jsonl',mp,Path(td)/'hub',protocol='a2a')
            self.assertEqual(cp.returncode,20); self.assertEqual(obj['code'],'ADAPTER_ROLE_KEY_MISMATCH')

    def test_downstream_checker_reject_is_exact_and_no_output_is_published(self):
        from qorhub_adapter.adapter import convert
        with tempfile.TemporaryDirectory() as td:
            pkgcopy=Path(td)/'pkg'; shutil.copytree(PKG,pkgcopy,ignore=shutil.ignore_patterns('__pycache__'))
            with open(pkgcopy/'README.md','a',encoding='utf-8',newline=chr(10)) as fh: fh.write('mutation-only tree change'+chr(10))
            res=convert('mcp',FIX/'mcp-accept.jsonl',FIX/'mapping.json',Path(td)/'hub.jsonl',REPO,package_root=pkgcopy)
            self.assertEqual(res['exit_code'],20); self.assertEqual(res['verdict'],'REJECT')
            self.assertEqual(res['checker_report']['reject']['code'],'INTERFACE_CONTRACT_STALE_TREE_SHA')
            self.assertFalse((Path(td)/'hub.jsonl').exists())

    def test_cli_exit_uses_checker_verdict_not_successful_conversion(self):
        import qorhub_adapter.adapter as ad
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'hub.jsonl'; buf=io.StringIO()
            with mock.patch.object(ad,'compute_tree_sha',return_value='0'*64), redirect_stdout(buf):
                rc=ad.main(['mcp','--transcript',str(FIX/'mcp-accept.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(out),'--repo-root',str(REPO)])
            obj=json.loads(buf.getvalue()); self.assertEqual(rc,20); self.assertEqual(obj['verdict'],'REJECT'); self.assertFalse(out.exists())

    def test_checker_receives_computed_tree_manifest(self):
        import qorhub_adapter.adapter as ad
        real=ad.check_log_bytes
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(ad,'check_log_bytes',side_effect=real) as wrapped:
                res=ad.convert('mcp',FIX/'mcp-accept.jsonl',FIX/'mapping.json',Path(td)/'hub.jsonl',REPO)
            self.assertEqual(res['verdict'],'ACCEPT')
            kwargs=wrapped.call_args.kwargs
            self.assertIn('tree_manifests',kwargs); tree=kwargs['tree_manifests']['qorhub-adapter']; self.assertEqual(len(tree),40); int(tree,16)

    def test_stage_is_beside_out_log_so_publish_never_crosses_a_device(self):
        import errno
        import qorhub_adapter.adapter as ad
        real_replace=os.replace; calls=[]; out=None
        def same_device_only(src,dst):
            if Path(dst)!=out: return real_replace(src,dst)
            calls.append((Path(src),Path(dst)))
            # A staged file outside the out-log directory stands in for a different mount.
            if Path(src).resolve().parent.parent!=Path(dst).resolve().parent:
                raise OSError(errno.EXDEV,'Invalid cross-device link')
            return real_replace(src,dst)
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'nested'/'deeper'/'hub.jsonl'  # closure variable read by same_device_only
            with mock.patch.object(ad.os,'replace',side_effect=same_device_only):
                res=ad.convert('mcp',FIX/'mcp-accept.jsonl',FIX/'mapping.json',out,REPO)
            self.assertEqual(res['verdict'],'ACCEPT'); self.assertEqual(res['exit_code'],0)
            self.assertEqual(len(calls),1); self.assertTrue(calls[0][0].name=='hub-log.jsonl')
            self.assertTrue(calls[0][0].parent.name.startswith(ad.STAGE_PREFIX))
            self.assertTrue(out.is_file()); self.assertEqual(sorted(x.name for x in out.parent.iterdir()),['hub.jsonl'])
            self.assertTrue(isinstance(res['log_head'],str) and res['log_head'])

    def test_stage_directory_lives_in_out_log_parent_while_checker_runs(self):
        import qorhub_adapter.adapter as ad
        real=ad.check_log_bytes; seen=[]
        with tempfile.TemporaryDirectory() as td:
            out_parent=Path(td)/'mount'
            def spy(*a,**k):
                seen.append(sorted(x.name for x in out_parent.iterdir())); return real(*a,**k)
            with mock.patch.object(ad,'check_log_bytes',side_effect=spy):
                res=ad.convert('mcp',FIX/'mcp-accept.jsonl',FIX/'mapping.json',out_parent/'hub.jsonl',REPO)
            self.assertEqual(res['verdict'],'ACCEPT'); self.assertEqual(len(seen),1)
            self.assertEqual(len(seen[0]),1); self.assertTrue(seen[0][0].startswith(ad.STAGE_PREFIX))
            self.assertEqual([x.name for x in out_parent.iterdir()],['hub.jsonl'])

    def test_refuse_reject_and_crash_leave_no_stage_dir_no_out_log_no_new_dirs(self):
        import qorhub_adapter.adapter as ad
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)/'base'; base.mkdir()
            # REFUSE before staging: nested out-log directories are never created.
            out=base/'a'/'b'/'hub.jsonl'
            cp,obj=self.run_inline(FIX/'mcp-missing-result.jsonl',out=out)
            self.assertEqual(obj['code'],'ADAPTER_MISSING_RESULT'); self.assertEqual(list(base.iterdir()),[])
            # Checker REJECT after staging: stage dir and the directories made for it are removed.
            buf=io.StringIO()
            with mock.patch.object(ad,'compute_tree_sha',return_value='0'*40), redirect_stdout(buf):
                rc=ad.main(['mcp','--transcript',str(FIX/'mcp-accept.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(out),'--repo-root',str(REPO)])
            obj=json.loads(buf.getvalue()); self.assertEqual(rc,20); self.assertEqual(obj['verdict'],'REJECT')
            self.assertIsNone(obj['log_head']); self.assertIsNone(obj['log']); self.assertEqual(list(base.iterdir()),[])
            # Existing out-log directory survives a REJECT and holds nothing afterwards.
            keep=base/'keep'; keep.mkdir(); out2=keep/'hub.jsonl'
            with mock.patch.object(ad,'compute_tree_sha',return_value='0'*40), redirect_stdout(io.StringIO()):
                rc=ad.main(['mcp','--transcript',str(FIX/'mcp-accept.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(out2),'--repo-root',str(REPO)])
            self.assertEqual(rc,20); self.assertTrue(keep.is_dir()); self.assertEqual(list(keep.iterdir()),[])
            # Crash after staging started: named internal error, nothing left behind.
            buf=io.StringIO()
            with mock.patch.object(ad,'append_hop',side_effect=RuntimeError('boom')), redirect_stdout(buf):
                rc=ad.main(['mcp','--transcript',str(FIX/'mcp-accept.jsonl'),'--mapping',str(FIX/'mapping.json'),'--out-log',str(out),'--repo-root',str(REPO)])
            obj=json.loads(buf.getvalue()); self.assertEqual(rc,20); self.assertEqual(obj['code'],'ADAPTER_INTERNAL_ERROR')
            self.assertEqual([x.name for x in base.iterdir()],['keep']); self.assertEqual(list(keep.iterdir()),[])

    def test_no_socket_use_or_banned_wording(self):
        banned=re.compile(r'\b('+'|'.join(['anti'+'-cheat','verified '+'skill','who'+'-held','attest'+'ed','attest'+'ation','pro'+'ven','pro'+'ves','nov'+'el'])+r')\b',re.I)
        for p in PKG.rglob('*'):
            if p.is_file() and '__pycache__' not in p.parts:
                text=p.read_text(encoding='utf-8',errors='replace')
                self.assertNotRegex(text,banned); self.assertNotIn('import '+'socket',text); self.assertNotIn('http' + '://', text)

if __name__=='__main__': unittest.main()
