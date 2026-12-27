#!/usr/bin/env python3
"""Isolated tests; never connects to a remote host or runs a project build."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

RUNNER = Path(__file__).with_name('offload-job.py')
SHELL = Path(__file__).with_name('offload')

class Jobs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.base = Path(self.tmp.name)
        self.root = self.base/'work'; self.root.mkdir(); (self.root/'input').write_text('original')
    def tearDown(self):
        self.tmp.cleanup()
    def request(self, name, code, **extra):
        out = self.base/name
        config = dict(id=name, root=str(self.root), out=str(out), lock=str(self.base/'lock'),
                      identity=dict(label='test job', owner='runner/test', sessionId='test-session', project='test', machine='test-host'),
                      install='', command=[sys.executable, '-c', code], local=False)
        config.update(extra)
        path = self.base/(name+'.json'); path.write_text(json.dumps(config))
        return path, out
    def execute(self, path, env=None):
        return subprocess.run([sys.executable,str(RUNNER),str(path)],capture_output=True,text=True,env=env,timeout=15)
    def test_identity_required_before_admission(self):
        for key in ('label', 'owner', 'sessionId', 'project', 'machine'):
            p,o=self.request('missing-'+key,'raise Exception("must not run")')
            config=json.loads(p.read_text()); del config['identity'][key]
            p.write_text(json.dumps(config))
            r=self.execute(p)
            self.assertEqual(r.returncode,2); self.assertIn(key,r.stderr)
            self.assertFalse(o.exists()); self.assertFalse((self.base/'lock').exists())
    def test_wrapper_requires_identity_before_network(self):
        for options in ([], ['--label','x'], ['--label','x','--owner','Codex'],
                        ['--label',' ','--owner','Codex','--session','session']):
            r=subprocess.run(['bash',str(SHELL),*options,'--','true'],cwd=self.root,
                env=dict(os.environ,OFFLOAD_HOME=str(self.base/'evidence'),OFFLOAD_HOST='must-not-connect.invalid'),
                capture_output=True,text=True,timeout=5)
            self.assertEqual(r.returncode,2); self.assertIn('required nonempty identity',r.stderr)
            self.assertFalse((self.base/'evidence').exists())
    def test_status_reports_capacity_and_exclusive(self):
        import importlib.util, io, contextlib, fcntl
        spec=importlib.util.spec_from_file_location('farm_status',RUNNER.with_name('offload-status.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        lock=str(self.base/'status-lock')
        with open(lock,'w') as barrier, open(lock+'.slot0','w') as slot:
            fcntl.flock(slot,fcntl.LOCK_EX)
            out=io.StringIO()
            with contextlib.redirect_stdout(out): module.status(lock,6)
            self.assertIn('1/6 occupied, 5 free',out.getvalue())
            self.assertIn('available now: 5',out.getvalue())
            fcntl.flock(barrier,fcntl.LOCK_EX)
            out=io.StringIO()
            with contextlib.redirect_stdout(out): module.status(lock,6)
            self.assertIn('exclusive: active',out.getvalue())
            self.assertIn('available now: 0',out.getvalue())
    def test_status_reports_windows_free_space_against_guard(self):
        import importlib.util, io, contextlib
        spec=importlib.util.spec_from_file_location('farm_status_disk',RUNNER.with_name('offload-status.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        for minimum, state in ((0.000001,'open'), (1e12,'REFUSING new jobs'), (0,'off')):
            out=io.StringIO()
            with contextlib.redirect_stdout(out): module.disk(str(self.base), minimum)
            self.assertRegex(out.getvalue(), r'windows C: free: [0-9.]+ GiB; admission guard .*: '+state)
        out=io.StringIO()
        with contextlib.redirect_stdout(out): module.disk(str(self.base/'missing'), 50)
        self.assertIn('unreadable', out.getvalue())
    def test_exit_and_logs(self):
        p,o=self.request('fail','print("command detail"); raise SystemExit(7)')
        r=self.execute(p); data=json.loads((o/'result.json').read_text())
        self.assertEqual(r.returncode,1); self.assertEqual(data['exitCode'],7)
        self.assertEqual(data['identity']['sessionId'],'test-session')
        self.assertIn('command detail',(o/'command.log').read_text())
    def test_install_cache_is_per_job_and_removed(self):
        code=('import os,pathlib; c=os.environ["BUN_INSTALL_CACHE_DIR"]; s=os.environ["npm_config_store_dir"]; '
              'pathlib.Path(c).mkdir(parents=True); (pathlib.Path(c)/"pkg").write_text("x"); print("CACHE="+c); print("STORE="+s)')
        seen=[]
        for name,tail in (('cache-pass',''),('cache-fail','; raise SystemExit(3)')):
            p,o=self.request(name,code+tail); self.execute(p)
            data=json.loads((o/'result.json').read_text()); log=(o/'command.log').read_text()
            cache=log.split('CACHE=')[1].split()[0]; store=log.split('STORE=')[1].split()[0]
            self.assertEqual(data['installCache'],{'isolated':True,'removed':True})
            self.assertFalse(Path(cache).exists()); self.assertFalse(Path(cache).parent.exists())
            self.assertEqual(Path(cache).parent,Path(store).parent)
            self.assertNotIn(str(Path.home()/'.bun'),cache)
            seen.append(Path(cache).parent)
        self.assertNotEqual(seen[0],seen[1])
    def test_source_commit_reaches_job_env(self):
        code='import os; print("SRC="+os.environ.get("OFFLOAD_SOURCE_COMMIT","<none>"))'
        p,o=self.request('src-set',code,sourceCommit='abc1234'); self.execute(p)
        self.assertIn('SRC=abc1234',(o/'command.log').read_text())
        p,o=self.request('src-unset',code); self.execute(p)
        self.assertIn('SRC=<none>',(o/'command.log').read_text())
    def test_install_failure_skips_command(self):
        p,o=self.request('install','raise Exception("must not run")',install='echo dependency-detail; exit 9')
        self.execute(p); data=json.loads((o/'result.json').read_text())
        self.assertEqual(data['exitCode'],9); self.assertFalse((o/'command.log').exists())
        self.assertIn('dependency-detail',(o/'install.log').read_text())
    def test_shared_lock(self):
        code='import time; print("start", time.time(), flush=True); time.sleep(.4); print("end", time.time())'
        p,a=self.request('a',code,exclusive=True); q,b=self.request('b',code,exclusive=True)
        with open(os.devnull,'w') as sink:
            x=subprocess.Popen([sys.executable,str(RUNNER),str(p)],stdout=sink)
            y=subprocess.Popen([sys.executable,str(RUNNER),str(q)],stdout=sink)
            self.assertEqual(x.wait(timeout=15),0); self.assertEqual(y.wait(timeout=15),0)
        intervals=sorted([[float(line.split()[1]) for line in (o/'command.log').read_text().splitlines()] for o in (a,b)])
        self.assertLessEqual(intervals[0][1],intervals[1][0])
    def test_manifest_uncommitted_input(self):
        p,a=self.request('a','pass'); self.execute(p)
        (self.root/'input').write_text('changed')
        q,b=self.request('b','pass'); self.execute(q)
        self.assertNotEqual(json.loads((a/'result.json').read_text())['inputSha256'],json.loads((b/'result.json').read_text())['inputSha256'])
    def test_local_pressure_refuses(self):
        bins=self.base/'bin'; bins.mkdir()
        for name,body in [('memory_pressure','echo pressure'),('sysctl','echo 4')]:
            p=bins/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o755)
        p,o=self.request('pressure','raise Exception("must not run")',local=True)
        r=self.execute(p,dict(os.environ,PATH=str(bins)+':'+os.environ['PATH']))
        self.assertEqual(r.returncode,1); self.assertFalse((o/'command.log').exists())
    def test_interrupt_stops_child_and_records(self):
        p,o=self.request('interrupt','import time; print("ready",flush=True); time.sleep(60)')
        with open(os.devnull,'w') as sink:
            x=subprocess.Popen([sys.executable,str(RUNNER),str(p)],stdout=sink,stderr=sink)
            for _ in range(100):
                if (o/'command.log').exists() and 'ready' in (o/'command.log').read_text():break
                time.sleep(.05)
            x.terminate(); self.assertEqual(x.wait(timeout=15),1)
        self.assertEqual(json.loads((o/'result.json').read_text())['status'],'interrupted')
    def mock_remote_wrapper(self):
        """offload against a local stand-in for the remote host (ssh/rsync shims); returns (script, env)."""
        import shutil
        real_rsync=shutil.which('rsync')
        bins=self.base/'mock-bin'; bins.mkdir()
        remote=self.base/'remote'; remote.mkdir()
        ssh=bins/'ssh'
        ssh.write_text('#!'+sys.executable+'\nimport os,sys,subprocess\ns=sys.stdin.read()\nif s.startswith("getent passwd") or (s.startswith("python3 -c ") and "pwd.getpwuid" in s):\n print(os.environ["MOCK_REMOTE"])\nelse:\n sys.exit(subprocess.run(["bash","-s"],input=s,text=True).returncode)\n')
        ssh.chmod(0o755)
        rs=bins/'rsync'
        rs.write_text('#!'+sys.executable+'\n'+'''\
import os
from pathlib import Path
import subprocess
import sys
import time

args = sys.argv[1:]
if args[0] == '--server':
    base_receiver = '/bases/v2/' in args[-1]
    gate = os.environ.get('MOCK_BASE_PAUSE') if base_receiver else None
    if gate:
        # Reaching this point means the base wrapper selected its basis while locked.
        assert any(arg.startswith('--link-dest=') for arg in args)
        Path(gate + '.ready').touch()
        until = time.monotonic() + 12
        while not Path(gate + '.release').exists() and time.monotonic() < until:
            time.sleep(.02)
    if base_receiver and os.environ.get('MOCK_BASE_FAIL'):
        sys.exit(23)
    os.execv(os.environ['REAL_RSYNC'], [os.environ['REAL_RSYNC'], *args])

output, base_upload = [], False
it = iter(args)
for arg in it:
    if arg == '-e':
        next(it)
    elif arg.startswith('--rsync-path=') and 'base-receive' in arg:
        base_upload = True
        output += ['-e', str(Path(__file__).with_name('local-rsh')),
                   arg.replace('wsl.exe -e ', '', 1)]
    elif not arg.startswith('--rsync-path='):
        output.append(arg)
if not base_upload:
    output = [arg.removeprefix('must-not-connect.invalid:') for arg in output]
sys.exit(subprocess.run([os.environ['REAL_RSYNC'], *output]).returncode)
''')
        rs.chmod(0o755)
        rsh = bins/'local-rsh'
        rsh.write_text('#!' + sys.executable + '\n' + '''\
import os
import shlex
import sys

host, command, *arguments = sys.argv[1:]
if host != "must-not-connect.invalid":
    sys.exit("unexpected fixture host")
if arguments:
    command += " " + shlex.join(arguments)
os.execv("/bin/sh", ["sh", "-c", command])
''')
        rsh.chmod(0o755)
        env=dict(os.environ,PATH=str(bins)+':'+os.environ['PATH'],MOCK_REMOTE=str(remote.resolve()),REAL_RSYNC=real_rsync,OFFLOAD_HOME=str(self.base/'evidence'),OFFLOAD_HOST='must-not-connect.invalid',OFFLOAD_KEEP_WORK='1',OFFLOAD_MIN_FREE_GB='0')
        # Isolate the global remote lock too: this test does not contact WSL.
        text = SHELL.read_text()
        for lock in ('offload.lock', 'offload-ssh.lock', 'offload-secondary.lock'):
            text = text.replace('/tmp/' + lock, str(self.base / lock))
        copy=self.base/'offload'; copy.write_text(text)
        shutil.copy(RUNNER,self.base/'offload-job.py')
        shutil.copy(RUNNER.with_name('offload-evidence.py'),self.base/'offload-evidence.py')
        return copy, env
    def wrap(self, copy, env, code, *options):
        return subprocess.run(['bash',str(copy),*options,'--label','test job','--owner','runner/test','--session','test-session','--install','','--',sys.executable,'-c',code],cwd=self.root,env=env,capture_output=True,text=True,timeout=60)
    def test_remote_wrapper_isolated_and_evidence_returned(self):
        copy,env=self.mock_remote_wrapper()
        code='from pathlib import Path; print(Path("input").read_text()); raise SystemExit(7)'
        r=self.wrap(copy,env,code)
        self.assertEqual(r.returncode,1,r.stderr+r.stdout)
        reports=list((self.base/'evidence').glob('*/result.json')); self.assertEqual(len(reports),1,r.stderr)
        data=json.loads(reports[0].read_text());self.assertEqual(data['exitCode'],7)
        self.assertEqual(data['identity']['sessionId'],'test-session')
        self.assertIn('original',reports[0].with_name('command.log').read_text())
        (self.root/'input').write_text('later')
        self.assertEqual(Path(data['root'],'input').read_text(),'original')
        # Not a git repository: nothing can be proven about the source.
        self.assertIsNone(data['sourceTree']); self.assertIsNone(data['sourceDirty'])
        self.assertIn('offload: source unverified',r.stderr)

    def test_alternate_remote_profiles_use_their_transports_and_locks(self):
        copy, env = self.mock_remote_wrapper()
        env.update(OFFLOAD_SSH_HOST=env['OFFLOAD_HOST'], OFFLOAD_SSH_MIN_FREE_GB='0',
                   OFFLOAD_SECONDARY_HOST=env['OFFLOAD_HOST'], OFFLOAD_SECONDARY_MIN_FREE_GB='0')
        expected = {'ssh': (2, 'ssh'), 'secondary': (4, 'wsl')}
        for pool, (capacity, transport) in expected.items():
            with self.subTest(pool=pool):
                pool_env = dict(env, OFFLOAD_HOME=str(self.base / ('evidence-' + pool)), OFFLOAD_BASE='1')
                result = self.wrap(copy, pool_env, 'pass', '--' + pool)
                self.assertEqual(result.returncode, 0, result.stderr)
                receipt, = Path(pool_env['OFFLOAD_HOME']).glob('*/result.json')
                record = json.loads(receipt.read_text())
                recovery = json.loads(receipt.with_name('.recovery.json').read_text())
                self.assertEqual(record['pool'], pool)
                self.assertEqual(record['poolSlots'], capacity)
                self.assertEqual(record['lock'], str(self.base / f'offload-{pool}.lock'))
                self.assertEqual(recovery.get('transport', 'wsl'), transport)
                self.assertEqual('base' in record, pool == 'secondary')

    def test_wrapper_refuses_invalid_remote_connection_values_before_upload(self):
        copy, env = self.mock_remote_wrapper()
        alias = self.wrap(copy, dict(env, OFFLOAD_HOST='host alias'), 'pass')
        self.assertEqual(alias.returncode, 2, alias.stderr)
        self.assertIn('use a plain SSH host alias', alias.stderr)
        self.assertFalse((self.base / 'evidence').exists())

        home = self.wrap(copy, dict(env, MOCK_REMOTE=str(self.base / 'remote with spaces')), 'pass')
        self.assertEqual(home.returncode, 2, home.stderr)
        self.assertIn('invalid remote home', home.stderr)
        self.assertFalse((self.base / 'remote' / 'offload' / 'runs').exists())

    def test_record_names_the_uploaded_tree(self):
        """The source record identifies HEAD and the exact tree sent to the host."""
        # Every ignore source git reads, including core.excludesFile, isolated from the user's own.
        gconf=self.base/'gitconfig-global'; gexcl=self.base/'global-excludes'
        gexcl.write_text('excluded-globally\n'); gconf.write_text(f'[core]\n\texcludesFile = {gexcl}\n')
        genv=dict(os.environ,GIT_CONFIG_GLOBAL=str(gconf),GIT_CONFIG_NOSYSTEM='1')
        def git(*a, cwd=None):
            return subprocess.run(['git','-c','user.name=t','-c','user.email=t@t','-c','commit.gpgsign=false',*a],cwd=cwd or self.root,env=genv,capture_output=True,text=True,check=True).stdout.strip()
        def recompute(snapshot):
            # Independent of the tool: a fresh repository over a copy of the uploaded tree.
            import shutil
            fresh=Path(tempfile.mkdtemp(dir=self.base)); shutil.copytree(snapshot,fresh/'t',symlinks=True)
            git('init','-q',cwd=fresh/'t'); git('add','--all','--force','.',cwd=fresh/'t')
            return git('write-tree',cwd=fresh/'t')
        def check(record, snapshot):
            self.assertIn('sourceDirty',record,'record omits sourceDirty')
            self.assertIsInstance(record['sourceDirty'],bool)
            self.assertEqual(record['sourceTree'],recompute(snapshot))
            self.assertEqual(record['sourceDirty'],record['sourceTree']!=git('rev-parse','HEAD^{tree}'))
        git('init','-q'); (self.root/'.gitignore').write_text('ignored/\n*.tracked-ignored\n'); (self.root/'run.sh').write_text('echo\n'); (self.root/'run.sh').chmod(0o755)
        (self.root/'keep.tracked-ignored').write_text('in HEAD'); (self.root/'dropme').mkdir(); (self.root/'dropme'/'f').write_text('tracked')
        (self.root/'gone').write_text('deleted later'); (self.root/'odd name\nwith newline').write_text('tracked')
        git('add','-A'); git('add','--force','keep.tracked-ignored'); git('commit','-qm','base'); head=git('rev-parse','HEAD')
        # Present in the work tree, ignored only outside .gitignore: never uploaded.
        (self.root/'.git'/'info').mkdir(exist_ok=True); (self.root/'.git'/'info'/'exclude').write_text('excluded-locally\n')
        (self.root/'excluded-locally').write_text('local only'); (self.root/'excluded-globally').write_text('local only')
        (self.root/'ignored').mkdir(); (self.root/'ignored'/'x').write_text('not uploaded')
        self.assertEqual(git('status','--porcelain'),'')
        copy,env=self.mock_remote_wrapper(); env.update(GIT_CONFIG_GLOBAL=str(gconf),GIT_CONFIG_NOSYSTEM='1')
        def run(script=copy, **extra):
            r=subprocess.run(['bash',str(script),'--label','test job','--owner','runner/test','--session','test-session','--install','','--',sys.executable,'-c','pass'],cwd=self.root,env=dict(env,**extra),capture_output=True,text=True,timeout=60)
            self.assertEqual(r.returncode,0,r.stderr)
            reports=sorted((self.base/'evidence').glob('*/result.json'),key=lambda p:p.stat().st_mtime)
            return r, json.loads(reports[-1].read_text())
        def assert_clean(record):
            self.assertIs(record['sourceDirty'],False); self.assertEqual(record['sourceCommit'],head)
            self.assertEqual(record['sourceTree'],git('rev-parse','HEAD^{tree}'))
        r,clean=run()
        assert_clean(clean); check(clean,clean['root'])
        for name in ('excluded-locally','excluded-globally','ignored'): self.assertFalse(Path(clean['root'],name).exists(),name)
        self.assertEqual(Path(clean['root'],'keep.tracked-ignored').read_text(),'in HEAD')
        self.assertEqual(Path(clean['root'],'odd name\nwith newline').read_text(),'tracked')
        self.assertIn(f'offload: source {head} (clean; tree {clean["sourceTree"]})',r.stderr)
        # Planted mutant: the old .gitignore-only filter uploads both locally ignored files and
        # drops the tracked .gitignore-matched one, so the clean checkout no longer reads clean.
        mutant=self.base/'offload-mutant.sh'
        text=copy.read_text(); old='rev-parse --is-inside-work-tree 2>/dev/null)" = true ]'
        self.assertEqual(text.count(old),1); mutant.write_text(text.replace(old,old.replace('= true','= never')))
        _,old_filter=run(mutant)
        with self.assertRaises(AssertionError): assert_clean(old_filter)
        self.assertTrue(Path(old_filter['root'],'excluded-globally').exists())
        self.assertFalse(Path(old_filter['root'],'keep.tracked-ignored').exists())
        # Dirty: a modified, an untracked unignored (with a space), a deleted tracked file and OFFLOAD_EXCLUDE.
        (self.root/'input').write_text('modified'); (self.root/'new file').write_text('untracked'); (self.root/'gone').unlink()
        r,dirty=run(OFFLOAD_EXCLUDE='dropme')
        self.assertEqual(Path(dirty['root'],'new file').read_text(),'untracked')
        self.assertFalse(Path(dirty['root'],'gone').exists()); self.assertFalse(Path(dirty['root'],'dropme').exists())
        self.assertFalse(Path(dirty['root'],'excluded-locally').exists())
        self.assertIs(dirty['sourceDirty'],True); self.assertEqual(dirty['sourceCommit'],head)
        self.assertNotEqual(dirty['sourceTree'],clean['sourceTree']); check(dirty,dirty['root'])
        self.assertNotIn(f'offload: source {head}',r.stderr); self.assertIn('+ uncommitted changes; sourceDirty)',r.stderr)
        self.assertEqual(git('diff','--cached','--name-only'),'')  # the repository's own index untouched
        self.assertEqual(git('diff','--name-status'),'D\tgone\nM\tinput')
        # --local hashes the live tree as `git status` sees it. Without OFFLOAD_EXCLUDE the upload is
        # the same file set, except a tracked .gitignore-matched file, which the live hash leaves out
        # (its throwaway index starts empty, so git add treats the file as ignored).
        _,full=run()
        live=json.loads(subprocess.run([sys.executable,str(RUNNER.with_name('offload-evidence.py')),'source-tree','--repo',str(self.root),'--tree',str(self.root),'--live','--commit',head],env=genv,capture_output=True,text=True,check=True).stdout)
        self.assertNotEqual(live['sourceTree'],full['sourceTree'])
        Path(full['root'],'keep.tracked-ignored').unlink()
        self.assertEqual(live,dict(sourceTree=recompute(full['root']),sourceDirty=True))
        # Planted control: the same record without the flag fails the check, and its summary
        # refuses to name HEAD as the source (older records read the same way).
        planted=dict(dirty); del planted['sourceDirty']
        with self.assertRaises(AssertionError): check(planted,dirty['root'])
        path=self.base/'planted.json'; path.write_text(json.dumps(planted))
        line=subprocess.run([sys.executable,str(RUNNER.with_name('offload-evidence.py')),'describe-source','--result',str(path)],capture_output=True,text=True).stdout
        self.assertTrue(line.startswith('source unverified'),line); self.assertNotIn(f'source {head}',line)

    def test_git_snapshot_preserves_selection_and_isolates_cloned_and_copied_files(self):
        import importlib.util
        import stat
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location('snapshot_evidence', RUNNER.with_name('offload-evidence.py'))
        evidence = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(evidence)

        (self.root / '.gitignore').write_text('ignored*\n')
        (self.root / 'ignored-tracked').write_text('tracked despite ignore')
        (self.root / 'deleted').write_text('deleted after adding')
        (self.root / 'module').mkdir()
        for name in ('private/fixture.png', 'private/skip', 'empty-parent/skip',
                     'pkg/node_modules/vendor', '.claude/worktrees/private',
                     'nested/.claude/worktrees/keep', 'nested/dir-only/contents', 'dir-only'):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'\x89PNG\r\n\x1a\n' + bytes(512))
        asset = self.root / 'private/fixture.png'
        asset.chmod(0o751)
        os.utime(asset, ns=(123_000_000_000, 123_000_000_000))
        (self.root / 'relative link').symlink_to('private/fixture.png')
        (self.root / 'source-dir').mkdir()
        (self.root / 'source-dir/child').write_text('tracked')
        outside = self.base / 'outside'
        outside.mkdir()
        (outside / 'child').write_text('outside the work tree')

        def git(*args):
            return subprocess.check_output(['git', '-C', self.root, *args], stderr=subprocess.PIPE)

        git('init', '-q')
        git('add', '-f', '.')
        git('update-index', '--add', '--cacheinfo', '160000,' + '12' * 20 + ',module')
        (self.root / 'module/private').write_text('submodule contents')
        (self.root / 'deleted').unlink()
        (self.root / 'source-dir/child').unlink()
        (self.root / 'source-dir').rmdir()
        (self.root / 'source-dir').symlink_to(outside, target_is_directory=True)
        (self.root / 'ignored-untracked').write_text('must stay local')
        (self.root / 'untracked file\nwith newline').write_text('included')
        (self.root / 'private').chmod(0o550)
        before, inode = asset.read_bytes(), asset.stat().st_ino
        excludes = ['.git', 'node_modules', '/.claude/worktrees', 'skip', 'dir-only/']

        # Compare the permissions produced by this rsync for an implied directory.
        listing = self.base / 'reference-files'
        listing.write_bytes(b'private/fixture.png\0')
        reference = self.base / 'reference'
        subprocess.run(['rsync', '-a', '--from0', f'--files-from={listing}',
                        str(self.root) + '/', str(reference) + '/'], check=True, capture_output=True)
        expected_mode = stat.S_IMODE((reference / 'private').stat().st_mode)

        native = evidence.snapshot_clone_function()
        cloned_assets = []
        def record_clone(source, target, name):
            cloned = native(source, target, name) if native else False
            if name == b'fixture.png':
                cloned_assets.append(cloned)
            return cloned

        for label, clone in (('native', record_clone), ('unsupported', lambda *_: False)):
            with self.subTest(label=label):
                snapshot = self.base / label
                original_copy = evidence.snapshot_file
                parent_time = []
                def capture_parent_time(source, target, name, *args):
                    if name == b'fixture.png':
                        parent_time.append(os.fstat(target).st_mtime_ns)
                    return original_copy(source, target, name, *args)
                with patch.object(evidence, 'snapshot_clone_function', return_value=clone), \
                        patch.object(evidence, 'snapshot_file', side_effect=capture_parent_time):
                    evidence.snapshot_git(self.root, snapshot, excludes)

                copied = snapshot / 'private/fixture.png'
                self.assertEqual(copied.read_bytes(), before)
                self.assertNotEqual(copied.stat().st_ino, inode)
                self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o751)
                self.assertEqual(copied.stat().st_mtime_ns, asset.stat().st_mtime_ns)
                self.assertEqual(stat.S_IMODE(copied.parent.stat().st_mode), expected_mode)
                self.assertEqual(copied.parent.stat().st_mtime_ns, parent_time[0])
                self.assertEqual(os.readlink(snapshot / 'relative link'), 'private/fixture.png')
                self.assertEqual(os.readlink(snapshot / 'source-dir'), str(outside))
                self.assertEqual(list((snapshot / 'empty-parent').iterdir()), [])
                self.assertEqual(list((snapshot / 'module').iterdir()), [])
                self.assertTrue((snapshot / 'nested/.claude/worktrees/keep').is_file())
                self.assertTrue((snapshot / 'ignored-tracked').is_file())
                self.assertTrue((snapshot / 'untracked file\nwith newline').is_file())
                self.assertTrue((snapshot / 'dir-only').is_file())
                for omitted in ('.git', 'pkg/node_modules', '.claude/worktrees', 'nested/dir-only',
                                'ignored-untracked', 'deleted', 'private/skip'):
                    self.assertFalse((snapshot / omitted).exists(), omitted)

                frozen = evidence.source_tree(snapshot, self.root)
                self.assertIsNotNone(frozen['sourceTree'])
                info = asset.stat()
                try:
                    with asset.open('r+b') as source:
                        source.seek(128)
                        source.write(b'edited original')
                    self.assertNotEqual(asset.read_bytes(), before)
                    self.assertEqual(copied.read_bytes(), before)
                    self.assertEqual(evidence.source_tree(snapshot, self.root), frozen)
                finally:
                    asset.write_bytes(before)
                    os.utime(asset, ns=(info.st_atime_ns, info.st_mtime_ns))

                with copied.open('r+b') as target:
                    target.seek(128)
                    target.write(b'changed')
                self.assertEqual(asset.read_bytes(), before)
                copied.write_bytes(before)
                self.assertEqual(evidence.stub_tree(snapshot, '/private/*.png', 'png')['files'], 1)
                self.assertEqual(copied.stat().st_size, 0)
                self.assertEqual(asset.read_bytes(), before)
                self.assertEqual(asset.stat().st_ino, inode)
        self.assertEqual(len(cloned_assets), 1)

    def test_git_snapshot_preserves_rsync_wildcard_excludes(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location('snapshot_evidence', RUNNER.with_name('offload-evidence.py'))
        evidence = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(evidence)
        subprocess.run(['git', '-C', self.root, 'init', '-q'], check=True)
        for name in ('assets/in.txt', 'assets/drop.bmp', 'nested/assets/in.txt',
                     'nested/assets/drop.bmp', 'nested/cache/entry', 'cache'):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        excludes = ['.git', '/assets/*.bmp', 'cache/']
        snapshot = self.base / 'wildcard'
        evidence.snapshot_git(self.root, snapshot, excludes)
        self.assertFalse((snapshot / 'assets/drop.bmp').exists())
        self.assertTrue((snapshot / 'nested/assets/drop.bmp').is_file())
        self.assertFalse((snapshot / 'nested/cache').exists())
        self.assertTrue((snapshot / 'cache').is_file())
        self.assertFalse(snapshot.with_name('wildcard.stage').exists())

    def test_upload_stub_matching_and_receipt(self):
        import hashlib
        (self.root/'assets'/'nested').mkdir(parents=True)
        (self.root/'other'/'assets').mkdir(parents=True)
        media = b'\x89PNG\r\n\x1a\n\x00' + os.urandom(5000)
        for name in ('assets/a.png', 'assets/nested/c.png', 'other/assets/a.png'):
            (self.root/name).write_bytes(media)
        (self.root/'assets/a.png').chmod(0o444)
        (self.root/'assets/fake.png').write_text('text named like an image')
        (self.root/'assets/utf16.png').write_bytes('a text file'.encode('utf-16'))
        (self.root/'assets/data.json').write_bytes(b'{"k":1}\0')
        (self.root/'assets/style.css').write_text('body {}')
        (self.root/'assets/link.png').symlink_to('../other/assets/a.png')
        copy, env = self.mock_remote_wrapper()
        r = self.wrap(copy, dict(env, OFFLOAD_STUB='/assets/*.png /assets/data.json /assets/style.css'), 'pass')
        self.assertEqual(r.returncode, 0, r.stderr)
        out, = (self.base/'evidence').glob('*/request.json')
        request = json.loads(out.read_text())
        result = json.loads(out.with_name('result.json').read_text())
        work = Path(request['root'])
        self.assertEqual((work/'assets/a.png').read_bytes(), b'')
        self.assertEqual((work/'assets/a.png').stat().st_mode & 0o777, 0o444)
        self.assertEqual((work/'assets/nested/c.png').read_bytes(), media)
        self.assertEqual((work/'other/assets/a.png').read_bytes(), media)
        self.assertEqual((work/'assets/fake.png').read_text(), 'text named like an image')
        self.assertEqual((work/'assets/utf16.png').read_bytes(), 'a text file'.encode('utf-16'))
        self.assertEqual((work/'assets/data.json').read_bytes(), b'{"k":1}\0')
        self.assertEqual((work/'assets/style.css').read_text(), 'body {}')
        self.assertEqual(os.readlink(work/'assets/link.png'), '../other/assets/a.png')
        summary = request['stub']
        self.assertEqual(summary, result['stub'])
        self.assertEqual((summary['files'], summary['bytes'], summary['keptText'],
                          summary['keptOtherExtension'], summary['keptUnrecognized']),
                         (1, len(media), 1, 2, 1))
        self.assertEqual(summary['listSha256'], hashlib.sha256(b'assets/a.png').hexdigest())
        self.assertIn('OFFLOAD_STUB stubbed 1 files', r.stderr)
        self.assertEqual((self.root/'assets/a.png').read_bytes(), media)
        r = self.wrap(copy, dict(env, OFFLOAD_STUB='/assets', OFFLOAD_STUB_EXT='json css'), 'pass')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('OFFLOAD_STUB stubbed 0 files', r.stderr)

    def test_stub_globstar_spaces_and_source_inode(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('upload_evidence', RUNNER.with_name('offload-evidence.py'))
        evidence = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(evidence)
        tree = self.base/'snapshot'
        (tree/'a b'/'one'/'two').mkdir(parents=True)
        source = self.root/'original.webp'
        media = b'RIFF\x10\0\0\0WEBPVP8 '
        source.write_bytes(media)
        for name in ('a b/zero.webp', 'a b/one/two/inner.webp'):
            os.link(source, tree/name)
        (tree/'a b'/'one'/'two'/'target.webp').symlink_to(source)
        (tree/'a b'/'folder.png').mkdir()
        (tree/'a b'/'folder.png'/'keep.webp').write_bytes(media)
        self.assertEqual(evidence.stub_tree(tree, '*.png', 'webp png')['files'], 0)
        self.assertEqual((tree/'a b'/'folder.png'/'keep.webp').read_bytes(), media)
        (tree/'a b'/'folder.png'/'keep.webp').unlink()
        with self.assertRaises(ValueError):
            evidence.stub_tree(tree, '/a/../b', 'webp')
        receipt = evidence.stub_tree(tree, '"/a b/**/*.webp"', 'webp')
        self.assertEqual(receipt['files'], 2)
        self.assertEqual(source.read_bytes(), media)
        self.assertEqual((tree/'a b'/'zero.webp').stat().st_size, 0)
        self.assertEqual((tree/'a b'/'one'/'two'/'inner.webp').stat().st_size, 0)
        self.assertTrue((tree/'a b'/'one'/'two'/'target.webp').is_symlink())

    def test_base_upload_reuse_modes_delete_and_write_isolation(self):
        (self.root/'media').write_bytes(os.urandom(512 * 1024))
        (self.root/'readonly').write_text('original mode')
        (self.root/'readonly').chmod(0o444)
        (self.root/'execute').write_text('original script')
        (self.root/'execute').chmod(0o751)
        (self.root/'link').symlink_to('input')
        copy, env = self.mock_remote_wrapper()
        env['OFFLOAD_BASE'] = '1'
        def run(label, code, cwd=None, **extra):
            result = subprocess.run(['bash', str(copy), '--label', label, '--owner', 'test',
                                     '--session', 'fixture', '--install', '', '--', sys.executable, '-c', code],
                                    cwd=cwd or self.root, env=dict(env, **extra), capture_output=True,
                                    text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            record, = [record for p in (self.base/'evidence').glob('*/result.json')
                       if (record := json.loads(p.read_text()))['identity']['label'] == label]
            request = self.base/'evidence'/record['id']/'request.json'
            self.assertEqual(record['base'], json.loads(request.read_text())['base'])
            return record
        first = run('cold', 'pass')
        key = first['base']['key']
        repo = self.base/'remote'/'offload'/'bases'/'v2'/key
        self.assertIsNone(first['base']['previous'])
        first_gen = repo/first['id']
        basis_inode = (first_gen/'media').stat().st_ino
        self.assertNotEqual(basis_inode, (Path(first['root'])/'media').stat().st_ino)

        # Same size and aligned mtime so only the checksum can detect changed bytes.
        source = self.root/'input'
        timestamp = source.stat().st_mtime_ns
        source.write_text('modified')
        os.utime(source, ns=(timestamp, timestamp))
        (self.root/'execute').unlink()
        second = run('warm', 'from pathlib import Path; p=Path("readonly"); p.chmod(0o644); '
                     'p.write_text("job-only"); Path("input").write_text("job-only"); Path("link").unlink()')
        self.assertEqual(second['base']['previous'], first['id'])
        self.assertLess(second['base']['sentBytes'], first['base']['sentBytes'] // 4)
        generation = repo/second['id']
        self.assertEqual(os.readlink(repo/'current'), second['id'])
        self.assertEqual((generation/'media').stat().st_ino, basis_inode)
        self.assertNotEqual((Path(second['root'])/'media').stat().st_ino, basis_inode)
        self.assertEqual((generation/'readonly').stat().st_mode & 0o777, 0o444)
        self.assertEqual((generation/'readonly').read_text(), 'original mode')
        self.assertEqual((Path(first['root'])/'execute').stat().st_mode & 0o777, 0o751)
        self.assertEqual((Path(first['root'])/'input').read_text(), 'original')
        self.assertEqual((generation/'input').read_text(), 'modified')
        self.assertEqual((Path(second['root'])/'input').read_text(), 'job-only')
        self.assertEqual(os.readlink(generation/'link'), 'input')
        self.assertFalse((generation/'execute').exists())
        self.assertFalse(first_gen.exists())

        same_name = self.base/'other'/'work'
        same_name.mkdir(parents=True)
        (same_name/'input').write_text('other project')
        other = run('other', 'pass', cwd=same_name)
        self.assertEqual(first['identity']['project'], other['identity']['project'])
        self.assertNotEqual(other['base']['key'], key)
        self.assertIsNone(other['base']['previous'])

        refused = self.wrap(copy, dict(env, OFFLOAD_BASE='link'), 'raise RuntimeError("must not run")')
        self.assertEqual(refused.returncode, 2)

    def test_base_concurrent_reader_prune_and_failed_upload(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('upload_evidence', RUNNER.with_name('offload-evidence.py'))
        evidence = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(evidence)
        (self.root/'large').write_bytes(os.urandom(256 * 1024))
        copy, env = self.mock_remote_wrapper()
        env['OFFLOAD_BASE'] = '1'
        cold = self.wrap(copy, env, 'pass')
        self.assertEqual(cold.returncode, 0, cold.stderr)
        first_path, = (self.base/'evidence').glob('*/result.json')
        first = json.loads(first_path.read_text())
        cache = self.base/'remote'/'offload'/'bases'/'v2'
        repo = cache/first['base']['key']
        current = repo/'current'
        gate = self.base/'receiver'
        cli = ['bash', str(copy), '--label', 'parallel', '--owner', 'test', '--session', 'fixture',
               '--install', '', '--', sys.executable, '-c']
        a = subprocess.Popen([*cli, 'from pathlib import Path; Path("input").write_text("A")'],
                             cwd=self.root, env=dict(env, MOCK_BASE_PAUSE=str(gate)),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(200):
                if gate.with_suffix('.ready').exists():
                    break
                time.sleep(.025)
            if not gate.with_suffix('.ready').exists():
                gate.with_suffix('.release').touch()
                self.fail(f'receiver never paused: {a.communicate(timeout=10)}')
            os.utime(current, ns=(1, 1), follow_symlinks=False)
            self.assertEqual(evidence.base_prune(cache, '0'), 0)
            self.assertEqual(os.readlink(current), first['id'])
            b = subprocess.Popen([*cli, 'from pathlib import Path; Path("input").write_text("B")'],
                                 cwd=self.root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            gate.with_suffix('.release').touch()
            output_b = b.communicate(timeout=20)
            self.assertEqual(b.returncode, 0, output_b)
        finally:
            gate.with_suffix('.release').touch()
            output_a = a.communicate(timeout=20)
        self.assertEqual(a.returncode, 0, output_a)
        new = [json.loads(p.read_text()) for p in (self.base/'evidence').glob('*/result.json') if p != first_path]
        self.assertEqual(len(new), 2)
        last = next(record for record in new if record['id'] == os.readlink(current))
        middle = next(record for record in new if record != last)
        self.assertEqual(middle['base']['previous'], first['id'])
        self.assertEqual(last['base']['previous'], middle['id'])
        self.assertEqual({(Path(record['root'])/'input').read_text() for record in new}, {'A', 'B'})
        self.assertEqual((repo/last['id']/'input').read_text(), 'original')

        failure = self.wrap(copy, dict(env, MOCK_BASE_FAIL='1'), 'raise RuntimeError("must not run")')
        self.assertEqual(failure.returncode, 2, failure.stderr)
        self.assertEqual(os.readlink(current), last['id'])
        self.assertEqual([p.name for p in repo.iterdir() if p.is_dir() and not p.is_symlink()], [last['id']])
        self.assertEqual(len(list((self.base/'evidence').glob('*/result.json'))), 3)
        os.utime(current, ns=(1, 1), follow_symlinks=False)
        self.assertEqual(evidence.base_prune(cache, '0'), 1)
        self.assertFalse(repo.exists())
        self.assertEqual({(Path(record['root'])/'input').read_text() for record in new}, {'A', 'B'})

    def test_pool_six_and_failure_releases_slot(self):
        code='import time; print("start",time.time(),flush=True); time.sleep(.7); print("end",time.time(),flush=True)'
        requests=[self.request('pool'+str(i),code+('; raise SystemExit(7)' if i==0 else '')) for i in range(8)]
        with open(os.devnull,'w') as sink:
            procs=[subprocess.Popen([sys.executable,str(RUNNER),str(p)],stdout=sink,stderr=sink) for p,o in requests]
            codes=[p.wait(timeout=20) for p in procs]
        self.assertEqual(codes,[1]+[0]*7)
        events=[]
        for p,o in requests:
            data=json.loads((o/'result.json').read_text()); self.assertEqual(data['poolSlots'],6)
            for line in (o/'command.log').read_text().splitlines():
                kind,t=line.split();events.append((float(t),1 if kind=='start' else -1))
        active=peak=0
        for t,delta in sorted(events):active+=delta;peak=max(peak,active)
        self.assertEqual(peak,6);self.assertEqual(active,0)

    def test_exclusive_drains_and_blocks_new_admission(self):
        import fcntl
        release=self.base/'release-first'
        first_code='from pathlib import Path; import time; print("start",time.time(),flush=True)\nwhile not Path('+repr(str(release))+').exists(): time.sleep(.01)\nprint("end",time.time(),flush=True)'
        code='import time; print("start",time.time(),flush=True); print("end",time.time(),flush=True)'
        p,a=self.request('first',first_code);q,b=self.request('exclusive',code,exclusive=True);r,c=self.request('late',code)
        children=[]
        def await_ready(predicate, detail):
            deadline=time.monotonic()+10
            while not predicate():
                if time.monotonic()>=deadline: self.fail(detail)
                time.sleep(.01)
        try:
            with open(os.devnull,'w') as sink:
                children.append(subprocess.Popen([sys.executable,str(RUNNER),str(p)],stdout=sink,stderr=sink))
                await_ready(lambda:(a/'command.log').exists() and 'start' in (a/'command.log').read_text(),'first command never became ready')
                children.append(subprocess.Popen([sys.executable,str(RUNNER),str(q)],stdout=sink,stderr=sink))
                with open(str(self.base/'lock')+'.admission','a+') as gate:
                    def exclusive_waiting():
                        try:
                            fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(gate,fcntl.LOCK_UN)
                            return False
                        except BlockingIOError: return True
                    await_ready(exclusive_waiting,'exclusive did not acquire admission while first held barrier')
                children.append(subprocess.Popen([sys.executable,str(RUNNER),str(r)],stdout=sink,stderr=sink))
                self.assertFalse((b/'command.log').exists());self.assertFalse((c/'command.log').exists())
                release.write_text('release')
                for child in children:self.assertEqual(child.wait(timeout=20),0)
            times=[[float(line.split()[1]) for line in (out/'command.log').read_text().splitlines()] for out in (a,b,c)]
            self.assertLessEqual(times[0][1],times[1][0]);self.assertLessEqual(times[1][1],times[2][0])
        finally:
            release.touch()
            for child in children:
                if child.poll() is None: child.kill()
            for child in children: child.wait(timeout=5)

    def test_legacy_exclusive_lock_is_respected(self):
        import fcntl
        lock=open(self.base/'lock','a+');fcntl.flock(lock,fcntl.LOCK_EX)
        p,o=self.request('legacy','print("ran")')
        with open(os.devnull,'w') as sink:
            proc=subprocess.Popen([sys.executable,str(RUNNER),str(p)],stdout=sink)
            time.sleep(.2);self.assertFalse((o/'command.log').exists())
            fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
            self.assertEqual(proc.wait(timeout=15),0)

    def test_local_pool_two(self):
        bins=self.base/'bin';bins.mkdir()
        for name,body in [('memory_pressure','echo normal'),('sysctl','echo 1')]:
            p=bins/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o755)
        code='import time; print("start",time.time(),flush=True); time.sleep(.3); print("end",time.time())'
        requests=[self.request('local'+str(i),code,local=True) for i in range(4)]
        env=dict(os.environ,PATH=str(bins)+':'+os.environ['PATH'])
        with open(os.devnull,'w') as sink:
            procs=[subprocess.Popen([sys.executable,str(RUNNER),str(p)],env=env,stdout=sink) for p,o in requests]
            for proc in procs:self.assertEqual(proc.wait(timeout=15),0)
        times=sorted([[float(line.split()[1]) for line in (o/'command.log').read_text().splitlines()] for p,o in requests])
        events=sorted([(t[0],1) for t in times]+[(t[1],-1) for t in times])
        active=peak=0
        for t,delta in events:active+=delta;peak=max(peak,active)
        self.assertEqual(peak,2);self.assertEqual(active,0)
        for p,o in requests:self.assertEqual(json.loads((o/'result.json').read_text())['poolSlots'],2)

    def test_local_wrapper_cancel_leaves_no_orphan_and_spares_neighbours(self):
        """A signal to one --local wrapper, queued or running, ends its
        runner and command and frees what it held; other wrappers' jobs keep running.
        On the code before the fix TERM/HUP left the runner (queued: holding admission,
        running: holding the slot and command) and INT left the wrapper waiting."""
        import fcntl,shutil,signal,uuid
        lock=self.base/'local.lock'
        text=SHELL.read_text();old='JOB_LOCK="/tmp/offload-local-$(id -u).lock"'
        self.assertEqual(text.count(old),1)
        # Isolated: own lock and evidence home, and a reserved host name.
        shell=self.base/'offload';shell.write_text(text.replace(old,'JOB_LOCK='+repr(str(lock))))
        for name in ('offload-job.py','offload-evidence.py'):shutil.copy(RUNNER.with_name(name),self.base/name)
        bins=self.base/'bin';bins.mkdir()
        for name,body in [('memory_pressure','echo normal'),('sysctl','echo 1')]:
            p=bins/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o755)
        env=dict(os.environ,PATH=str(bins)+':'+os.environ['PATH'],OFFLOAD_HOME=str(self.base/'home'),OFFLOAD_HOST='must-not-connect.invalid')
        started=[];markers=[]
        def ps():
            return subprocess.run(['ps','-axo','pid=,command='],capture_output=True,text=True).stdout.splitlines()
        def wrapper(tag,marker):
            log=(self.base/(tag+'.out')).open('w')
            code='import time; print("ready",flush=True); time.sleep(30) # '+marker
            with log:
                p=subprocess.Popen(['bash',str(shell),'--label',tag,'--owner','test','--session','test-session','--install','','--local','--',sys.executable,'-c',code],
                                   cwd=self.root,env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            started.append(p);return p
        def busy():
            n=0
            for i in range(2):
                try:h=open(f'{lock}.slot{i}','r+')
                except FileNotFoundError:continue
                with h:
                    try:fcntl.flock(h,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(h,fcntl.LOCK_UN)
                    except BlockingIOError:n+=1
            return n
        def until(pred):
            for _ in range(400):
                if pred():return True
                time.sleep(.05)
            return False
        def command_of(marker):return [l for l in ps() if marker in l and 'offload' not in l]
        def runner_of(tag):
            requests=[r for r in (self.base/'home').glob('*/request.json') if json.loads(r.read_text())['identity']['label']==tag]
            return requests,[l for l in ps() if any(str(r) in l for r in requests)]
        try:
            for phase in ('queued','running'):
                for signum in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
                    with self.subTest(phase=phase,signal=signum.name):
                        tag=f'target-{phase}-{signum.name}';marker=uuid.uuid4().hex;markers.append(marker)
                        neighbours=[wrapper(f'{tag}-neighbour{i}',marker+'n'+str(i)) for i in range(2 if phase=='queued' else 1)]
                        self.assertTrue(until(lambda:busy()==len(neighbours)))
                        target=wrapper(tag,marker+'t')
                        if phase=='queued':
                            self.assertTrue(until(lambda:'waiting' in (self.base/(tag+'.out')).read_text()))
                        else:
                            self.assertTrue(until(lambda:busy()==2 and command_of(marker+'t')))
                        os.kill(target.pid,signum)  # this wrapper only, as a runner's cancel sends it
                        self.assertEqual(target.wait(timeout=20),128+signum)
                        time.sleep(.5)
                        requests,runners=runner_of(tag)
                        self.assertEqual(len(requests),1)
                        self.assertEqual(runners,[]);self.assertEqual(command_of(marker+'t'),[])
                        self.assertEqual(busy(),len(neighbours))  # only the neighbours' slots
                        with open(str(lock)+'.admission','a+') as gate:  # queued cancel gave the gate back
                            fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(gate,fcntl.LOCK_UN)
                        if phase=='running':
                            self.assertEqual(json.loads((requests[0].parent/'result.json').read_text())['status'],'interrupted')
                        # Negative control: the other wrappers' jobs are untouched.
                        for i,n in enumerate(neighbours):
                            self.assertIsNone(n.poll());self.assertEqual(len(command_of(marker+'n'+str(i))),1)
                        for n in neighbours:
                            n.terminate();self.assertEqual(n.wait(timeout=20),143)
                        self.assertTrue(until(lambda:busy()==0))
        finally:
            # Only processes this test started: the wrappers' groups, then any runner or
            # command (its own session) still naming this test's directory or markers.
            for p in started:
                try:os.killpg(p.pid,signal.SIGKILL)
                except OSError:pass  # gone, or only zombies left (EPERM on macOS)
            for line in ps():
                if str(self.base) in line or any(m in line for m in markers):
                    try:os.kill(int(line.split()[0]),signal.SIGKILL)
                    except (OSError,ValueError):pass

    def test_timeout_kills_group_records_and_releases(self):
        for phase in ('command', 'install'):
            with self.subTest(phase=phase):
                childfile=self.root/('child-'+phase)
                code='import subprocess,sys,time; from pathlib import Path; p=subprocess.Popen([sys.executable,"-c","import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)"]); Path('+repr(str(childfile))+').write_text(str(p.pid)); print("ready",flush=True); time.sleep(60)'
                import shlex
                extra={'exclusive':True}
                if phase=='install':extra['install']=shlex.join([sys.executable,'-c',code])
                p,o=self.request('timeout-'+phase,code,**extra)
                # Shorten constants only in this isolated test process, not the production CLI.
                bootstrap='import importlib.util,json,sys; s=importlib.util.spec_from_file_location("job",sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.EXCLUSIVE_TIMEOUT_SECONDS=2; sys.exit(m.run(json.load(open(sys.argv[2]))))'
                t=time.monotonic()
                r=subprocess.run([sys.executable,'-c',bootstrap,str(RUNNER),str(p)],capture_output=True,text=True,timeout=8)
                self.assertEqual(r.returncode,124,r.stdout+r.stderr)
                d=json.loads((o/'result.json').read_text());self.assertEqual(d['status'],'timeout');self.assertTrue(d['timeout'])
                self.assertEqual(d['phase'],phase);self.assertGreaterEqual(d['heldSeconds'],2);self.assertLess(time.monotonic()-t,5)
                self.assertEqual(d['command'],[sys.executable,'-c',code]);self.assertTrue(childfile.exists())
                pid=int(childfile.read_text())
                for _ in range(50):
                    rr=subprocess.run(['ps','-o','stat=','-p',str(pid)],capture_output=True,text=True)
                    if not rr.stdout.strip() or rr.stdout.strip().startswith('Z'):break
                    time.sleep(.02)
                self.assertTrue(not rr.stdout.strip() or rr.stdout.strip().startswith('Z'),rr.stdout)
                q,after=self.request('after-'+phase,'pass',exclusive=True);self.assertEqual(self.execute(q).returncode,0)
                self.assertFalse(any(Path(str(self.base/'lock')+'.owners').glob('*.json')))

    def test_wait_notice_names_holder_and_duration(self):
        p,a=self.request('holder','import time; print("ready",flush=True); time.sleep(.8)',exclusive=True)
        q,b=self.request('waiter','pass')
        with open(os.devnull,'w') as sink:
            first=subprocess.Popen([sys.executable,str(RUNNER),str(p)],stdout=sink)
            for _ in range(100):
                if (a/'command.log').exists() and 'ready' in (a/'command.log').read_text():break
                time.sleep(.02)
            r=self.execute(q);self.assertEqual(first.wait(timeout=10),0)
        self.assertIn('test / runner/test / test job / test-session / test-host',r.stdout)
        self.assertIn('holder (',r.stdout);self.assertIn('/15 min,',r.stdout);self.assertEqual(r.returncode,0)

    def test_elapsed_limit_display_uses_recorded_deadline(self):
        import importlib.util, io, contextlib
        from unittest.mock import patch
        modules=[]
        for filename in ('offload-job.py','offload-status.py'):
            spec=importlib.util.spec_from_file_location(filename,RUNNER.with_name(filename))
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);modules.append(module)
        lock=str(self.base/'display-lock');owners=Path(lock+'.owners');owners.mkdir()
        for timeout, expected in ((900,'8.0/15 min'),(3600,'8.0/60 min'),(None,'8.0 min (limit unknown)')):
            record=dict(id='display',pid=os.getpid(),started=520,command=['true'],exclusive=True)
            if timeout is not None: record['timeoutSeconds']=timeout
            (owners/'display.json').write_text(json.dumps(record))
            for module in modules:
                output=io.StringIO()
                with patch.object(module.time,'time',return_value=1000),contextlib.redirect_stdout(output):
                    if hasattr(module,'describe_wait'): module.describe_wait(dict(lock=lock))
                    else: module.status(lock,6)
                self.assertIn(expected,output.getvalue())

    def test_timeout_policy_constants(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('job_policy',RUNNER);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        self.assertEqual(m.EXCLUSIVE_TIMEOUT_SECONDS,900);self.assertEqual(m.POOL_TIMEOUT_SECONDS,3600)

    @unittest.skipUnless(sys.platform.startswith('linux'),'requires Linux subreaper and procfs')
    def test_linux_subreaper_kills_reaps_setsid_and_doublefork_descendants(self):
        import signal
        for mode, pool in (('setsid', 'ssh'), ('doublefork', 'primary')):
            with self.subTest(mode=mode, pool=pool):
                ready=self.base/('ready-'+mode);release=self.base/('release-'+mode)
                pidfile=self.root/('escaped-pid-'+mode)
                writer='from pathlib import Path; import os,time; Path('+repr(str(pidfile))+').write_text(str(os.getpid())); Path('+repr(str(ready))+').write_text("ready")\nwhile not Path('+repr(str(release))+').exists(): time.sleep(.01)\nPath("late-output-'+mode+'").write_text("lost if prematurely cleaned")'
                if mode=='doublefork':
                    writer='import os\nif os.fork(): os._exit(0)\nos.setsid()\nif os.fork(): os._exit(0)\n'+writer
                command='import subprocess,sys,time; from pathlib import Path; subprocess.Popen([sys.executable,"-c",'+repr(writer)+'],start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\ndeadline=time.monotonic()+5\nwhile not Path('+repr(str(ready))+').exists():\n if time.monotonic()>deadline: raise RuntimeError("writer not ready")\n time.sleep(.01)'
                p,out=self.request('escaped-'+mode,command,pool=pool)
                try:
                    result=self.execute(p);self.assertEqual(result.returncode,0,result.stderr)
                    record=json.loads((out/'result.json').read_text())
                    self.assertTrue(record['cleanupEligible']);self.assertTrue(record['processBoundary']['quiescent'])
                    self.assertEqual(record['poolSlots'], 2 if pool == 'ssh' else 6)
                    pid=int(pidfile.read_text())
                    with self.assertRaises(ProcessLookupError):os.kill(pid,0)
                    release.touch();self.assertFalse((self.root/('late-output-'+mode)).exists())
                finally:
                    release.touch()
                    if pidfile.exists():
                        try:os.kill(int(pidfile.read_text()),signal.SIGKILL)
                        except ProcessLookupError:pass
    @unittest.skipIf(sys.platform.startswith('linux'),'non-Linux local preservation contract')
    def test_nonlinux_local_run_passes_but_never_claims_cleanup_eligibility(self):
        bins=self.base/'local-bin';bins.mkdir()
        for name,body in [('memory_pressure','echo normal'),('sysctl','echo 1')]:
            tool=bins/name;tool.write_text('#!/bin/sh\n'+body+'\n');tool.chmod(0o755)
        p,out=self.request('local-boundary','pass',local=True)
        result=self.execute(p,dict(os.environ,PATH=str(bins)+':'+os.environ['PATH']))
        self.assertEqual(result.returncode,0,result.stderr)
        record=json.loads((out/'result.json').read_text());self.assertFalse(record['cleanupEligible'])
        self.assertFalse(record['processBoundary']['available']);self.assertTrue(self.root.exists())

    def test_unavailable_or_failed_process_boundary_retains_work(self):
        for mode in ('unavailable','termination-failed'):
            with self.subTest(mode=mode):
                p,out=self.request('boundary-'+mode,'pass')
                bootstrap="""import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('job',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
mode=sys.argv[3]
class Boundary:
 available=mode!='unavailable'
 detail='injected kernel capability unavailable'
 def quiesce(self):
  if mode=='termination-failed': raise RuntimeError('injected descendant registry remained nonempty')
  return False
m.ProcessBoundary=Boundary
if mode=='unavailable':m.sys.platform='linux'
sys.exit(m.run(json.load(open(sys.argv[2]))))
"""
                response=subprocess.run([sys.executable,'-c',bootstrap,str(RUNNER),str(p),mode],capture_output=True,text=True,timeout=15)
                self.assertEqual(response.returncode,1,response.stderr)
                record=json.loads((out/'result.json').read_text())
                self.assertFalse(record['cleanupEligible']);self.assertTrue(self.root.exists())
                if mode=='unavailable':self.assertFalse((out/'command.log').exists())
                else:self.assertIn('nonempty',record['containmentError'])

    def test_capture_keeps_pool_and_exclusive_barrier_until_sealed(self):
        p,out=self.request('capture-lock','pass')
        bootstrap="""import importlib.util,json,sys,fcntl
from pathlib import Path
spec=importlib.util.spec_from_file_location('job',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
config=json.load(open(sys.argv[2]));original=m.evidence.capture
def capture(*args):
 for path in (config['lock'],config['lock']+'.slot0'):
  with open(path,'a+') as handle:
   try: fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
   except BlockingIOError: pass
   else: raise AssertionError('pool/barrier released before capture')
 Path(config['out'],'capture-lock-proof').write_text('held')
 return original(*args)
m.evidence.capture=capture
sys.exit(m.run(config))
"""
        response=subprocess.run([sys.executable,'-c',bootstrap,str(RUNNER),str(p)],capture_output=True,text=True,timeout=15)
        self.assertEqual(response.returncode,0,response.stderr)
        self.assertEqual((out/'capture-lock-proof').read_text(),'held');self.assertTrue((out/'complete.json').exists())
    def test_capture_exhausted_deadline_records_timeout_without_ready_marker(self):
        p,out=self.request('capture-deadline','pass')
        bootstrap="""import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('job',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
original=m.evidence.capture
def capture(root,out,baseline,deadline):
 m.time.monotonic=lambda:deadline+1
 return original(root,out,baseline,deadline)
m.evidence.capture=capture
sys.exit(m.run(json.load(open(sys.argv[2]))))
"""
        response=subprocess.run([sys.executable,'-c',bootstrap,str(RUNNER),str(p)],capture_output=True,text=True,timeout=15)
        self.assertEqual(response.returncode,124,response.stderr)
        result=json.loads((out/'result.json').read_text());self.assertEqual(result['status'],'timeout')
        self.assertFalse(result['cleanupEligible']);self.assertIn('deadline',result['captureError'])
        self.assertFalse((out/'complete.json').exists());self.assertTrue(self.root.exists())
        self.assertFalse(any(Path(str(self.base/'lock')+'.owners').glob('*.json')))

    @unittest.skipUnless(sys.platform == 'darwin', 'SSH pool (macOS) boundary: process groups + lsof')
    def test_ssh_boundary_kills_setsid_writer_under_work_and_allows_cleanup(self):
        import signal
        ready=self.base/'ready-ssh';release=self.base/'release-ssh';pidfile=self.base/'escaped-pid-ssh'
        writer='from pathlib import Path; import os,time; Path('+repr(str(pidfile))+').write_text(str(os.getpid())); Path('+repr(str(ready))+').write_text("ready")\nwhile not Path('+repr(str(release))+').exists(): time.sleep(.01)\nPath("late-output-ssh").write_text("lost if prematurely cleaned")'
        command='import subprocess,sys,time; from pathlib import Path; subprocess.Popen([sys.executable,"-c",'+repr(writer)+'],start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\ndeadline=time.monotonic()+5\nwhile not Path('+repr(str(ready))+').exists():\n if time.monotonic()>deadline: raise RuntimeError("writer not ready")\n time.sleep(.01)'
        p,out=self.request('ssh-escaped',command,pool='ssh')
        try:
            # lsof walks every open file of this user; a loaded Mac needs more than execute()'s 15 s.
            result=subprocess.run([sys.executable,str(RUNNER),str(p)],capture_output=True,text=True,timeout=90)
            self.assertEqual(result.returncode,0,result.stderr)
            record=json.loads((out/'result.json').read_text())
            self.assertTrue(record['processBoundary']['available']);self.assertTrue(record['processBoundary']['quiescent'])
            self.assertTrue(record['cleanupEligible']);self.assertEqual(record['poolSlots'],2)
            with self.assertRaises(ProcessLookupError):os.kill(int(pidfile.read_text()),0)
            release.touch();time.sleep(.2);self.assertFalse((self.root/'late-output-ssh').exists())
        finally:
            release.touch()
            if pidfile.exists():
                try:os.kill(int(pidfile.read_text()),signal.SIGKILL)
                except ProcessLookupError:pass

    def test_ssh_pool_two_and_flag_conflicts(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('job_pool',RUNNER);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        self.assertEqual(m.SSH_POOL_SLOTS,2);self.assertEqual(m.pool_capacity(dict(pool='ssh')),2)
        self.assertEqual(m.pool_capacity(dict()),6);self.assertEqual(m.pool_capacity(dict(local=True,pool='ssh')),2)
        env=dict(os.environ,OFFLOAD_HOME=str(self.base/'evidence'),OFFLOAD_SSH_HOST='must-not-connect.invalid')
        for extra,needle in ((['--local'],'different pools'),(['--exclusive'],'--exclusive is unavailable with --ssh')):
            r=subprocess.run(['bash',str(SHELL),'--ssh',*extra,'--label','x','--owner','o','--session','s','--','true'],
                             cwd=self.root,env=env,capture_output=True,text=True,timeout=5)
            self.assertEqual(r.returncode,2,r.stderr);self.assertIn(needle,r.stderr)
        r=subprocess.run(['bash',str(SHELL),'--ssh','--label','x','--owner','o','--session','s','--','true'],
                         cwd=self.root,env=dict(env,OFFLOAD_SSH_NICE='30'),capture_output=True,text=True,timeout=5)
        self.assertEqual(r.returncode,2);self.assertIn('OFFLOAD_SSH_NICE',r.stderr)
        self.assertFalse((self.base/'evidence').exists())

    def test_secondary_pool_four_and_flag_conflicts(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('job_pool',RUNNER);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        self.assertEqual(m.pool_capacity(dict(pool='secondary')),4);self.assertEqual(m.pool_capacity(dict()),6)
        env=dict(os.environ,OFFLOAD_HOME=str(self.base/'evidence'),OFFLOAD_SECONDARY_HOST='must-not-connect.invalid')
        for extra,needle in ((['--local'],'different pools'),(['--ssh'],'different pools'),(['--exclusive'],'--exclusive is unavailable with --secondary')):
            r=subprocess.run(['bash',str(SHELL),'--secondary',*extra,'--label','x','--owner','o','--session','s','--','true'],
                             cwd=self.root,env=env,capture_output=True,text=True,timeout=5)
            self.assertEqual(r.returncode,2,r.stderr);self.assertIn(needle,r.stderr)
        self.assertFalse((self.base/'evidence').exists())

    def test_pause_refuses_submissions_and_allows_override_and_status(self):
        off=self.base/'paused'; off.touch()
        env=dict(os.environ,OFFLOAD_HOME=str(self.base/'evidence'),OFFLOAD_HOST='must-not-connect.invalid',
                 OFFLOAD_SSH_HOST='must-not-connect.invalid',OFFLOAD_SECONDARY_HOST='must-not-connect.invalid',OFFLOAD_PAUSE_FILE=str(off))
        ident=['--label','x','--owner','o','--session','s']
        for extra in ([],['--local'],['--ssh'],['--secondary']):
            r=subprocess.run(['bash',str(SHELL),*extra,*ident,'--','true'],cwd=self.root,env=env,capture_output=True,text=True,timeout=5)
            self.assertEqual(r.returncode,2,r.stderr);self.assertIn('submissions are paused',r.stderr)
        self.assertFalse((self.base/'evidence').exists())
        # Names in the file limit the switch to those repos; the others meet the usual identity check.
        repo=self.base/'offrepo'; repo.mkdir(); subprocess.run(['git','init','-q',str(repo)],check=True)
        for listed,refused in (('offrepo\n',True),('another\n',False)):
            off.write_text(listed)
            r=subprocess.run(['bash',str(SHELL),'--label',' ','--owner','o','--session','s','--','true'],cwd=repo,env=env,capture_output=True,text=True,timeout=5)
            self.assertEqual(r.returncode,2);self.assertEqual('submissions are paused' in r.stderr,refused,r.stderr)
        off.write_text('')
        # The override bypasses the pause. Identity is still required.
        r=subprocess.run(['bash',str(SHELL),'--label',' ','--owner','o','--session','s','--','true'],cwd=self.root,
                         env=dict(env,OFFLOAD_RESUME_OVERRIDE='1'),capture_output=True,text=True,timeout=5)
        self.assertEqual(r.returncode,2);self.assertNotIn('submissions are paused',r.stderr);self.assertIn('required nonempty identity',r.stderr)
        r=subprocess.run(['bash',str(SHELL),'--status','--local'],cwd=self.root,env=env,capture_output=True,text=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr);self.assertIn('slots:',r.stdout)

    def test_bypass_disabled(self):
        r=subprocess.run(['bash',str(SHELL),'--no-lock','--','true'],capture_output=True,text=True)
        self.assertEqual(r.returncode,2)



class Evidence(unittest.TestCase):
    def setUp(self):
        import importlib.util
        self.tmp = tempfile.TemporaryDirectory(); self.base = Path(self.tmp.name)
        spec = importlib.util.spec_from_file_location('evidence_test', RUNNER.with_name('offload-evidence.py'))
        self.ev = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.ev)
        self.run = self.base/'remote'/'offload'/'runs'/'run-test'
        self.work = self.run/'work'; self.work.mkdir(parents=True)
        self.out = self.run/'evidence'; self.out.mkdir()
        self.local = self.base/'local'/'run-test'
        (self.work/'input').write_text('original')
        self.request = dict(id='run-test', root=str(self.work), out=str(self.out), local=False)
        self.result = dict(self.request, status='passed', exitCode=0, finished=time.time(), cleanupEligible=True, processBoundary=dict(available=True, quiescent=True, detail='unit protocol fixture'))
        (self.out/'.runner.lock').touch()
        self.ev.atomic_json(self.out/'result.json', self.result)
        self.ev.seal(self.out, self.request, self.result)
    def tearDown(self): self.tmp.cleanup()
    def reseal(self):
        self.ev.atomic_json(self.out/'result.json', self.result)
        self.ev.seal(self.out, self.request, self.result)
    def sha(self): return self.ev.read_json(self.out/'complete.json')['manifestSha256']
    def cleaned_local(self):
        import shutil
        manifest_sha = self.sha()
        self.ev.cleanup_remote(self.run, 'run-test', manifest_sha)
        shutil.copytree(self.out, self.local)
        self.ev.atomic_json(self.local/'receipt.json', dict(protocol=1, id='run-test', manifestSha256=manifest_sha))
        self.ev.atomic_json(self.local/'.recovery.json', dict(protocol=1,id='run-test',state='done',host='must-not-connect.invalid',remoteRun=str(self.run)))
    def test_capture_deadline_is_fail_closed(self):
        baseline=self.ev.inventory(self.work)
        (self.work/'output').write_text('new')
        with self.assertRaises(self.ev.EvidenceDeadline):
            self.ev.capture(self.work,self.out,baseline,time.monotonic()-1)
        self.assertTrue(self.work.exists());self.assertFalse((self.out/'artifacts').exists())

    def test_manifest_rejects_missing_extra_and_changed_evidence(self):
        log=self.out/'command.log';log.write_text('complete log');self.reseal()
        log.write_text('partial')
        with self.assertRaises(ValueError): self.ev.verify(self.out,'run-test')
        self.assertTrue(self.work.exists())
        log.write_text('complete log');log.unlink()
        with self.assertRaises(ValueError): self.ev.verify(self.out,'run-test')
        log.write_text('complete log');(self.out/'unexpected').write_text('stale')
        with self.assertRaises(ValueError): self.ev.verify(self.out,'run-test')
    def test_stale_running_and_mismatched_records_refuse_cleanup(self):
        self.result['status']='running';self.reseal()
        with self.assertRaises(ValueError): self.ev.cleanup_remote(self.run,'run-test',self.sha())
        self.result.update(status='passed',id='other-run');self.reseal()
        with self.assertRaises(ValueError): self.ev.cleanup_remote(self.run,'run-test',self.sha())
        self.result['id']='run-test';self.reseal()
        with self.assertRaises(ValueError): self.ev.verify(self.out,'run-test',dict(self.request, command=['stale']))
        self.assertTrue(self.work.exists())
    def test_legacy_lock_and_symlink_work_are_protected(self):
        (self.out/'complete.json').unlink()
        with self.assertRaises(FileNotFoundError): self.ev.cleanup_remote(self.run,'run-test','stale')
        self.reseal();(self.out/'.runner.lock').unlink()
        with self.assertRaises(ValueError): self.ev.cleanup_remote(self.run,'run-test',self.sha())
        (self.out/'.runner.lock').touch()
        import shutil
        outside=self.base/'protected';self.work.rename(outside);self.work.symlink_to(outside)
        with self.assertRaises(ValueError): self.ev.cleanup_remote(self.run,'run-test',self.sha())
        self.assertEqual((outside/'input').read_text(),'original')
    def test_cleanup_requires_recorded_kernel_boundary_even_with_eligible_flag(self):
        del self.result['processBoundary'];self.reseal()
        with self.assertRaises(ValueError):self.ev.cleanup_remote(self.run,'run-test',self.sha())
        self.assertTrue(self.work.exists())

    def test_active_run_lock_refuses_cleanup(self):
        import fcntl
        with (self.out/'.runner.lock').open('a+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError): self.ev.cleanup_remote(self.run,'run-test',self.sha())
        self.assertTrue(self.work.exists())
    def test_cleanup_failure_retries_and_is_idempotent(self):
        from unittest.mock import patch
        with patch.object(self.ev.shutil,'rmtree',side_effect=OSError('injected deletion failure')):
            with self.assertRaises(OSError): self.ev.cleanup_remote(self.run,'run-test',self.sha())
        self.assertTrue(self.work.exists());self.assertEqual(self.ev.read_json(self.run/'cleanup.json')['state'],'pending')
        self.ev.cleanup_remote(self.run,'run-test',self.sha());self.assertFalse(self.work.exists())
        self.ev.cleanup_remote(self.run,'run-test',self.sha());self.assertTrue(self.out.exists())
    def test_capture_preserves_command_changes_not_installed_dependencies(self):
        deps=self.work/'node_modules';deps.mkdir();(deps/'dependency').write_text('installed')
        (self.work/'removed').write_text('remove me')
        baseline=self.ev.inventory(self.work)
        (self.work/'input').write_text('changed');(self.work/'output').write_text('new')
        (self.work/'removed').unlink();(self.work/'link').symlink_to('output')
        report=self.ev.capture(self.work,self.out,baseline)
        self.assertEqual(report['files'],3);self.assertEqual(report['deleted'],1)
        self.assertEqual((self.out/'artifacts/input').read_text(),'changed')
        self.assertEqual((self.out/'artifacts/link').read_text(),'new')
        self.assertFalse((self.out/'artifacts/node_modules').exists())
    def test_capture_size_escape_and_instability_refuse(self):
        from unittest.mock import patch
        baseline=self.ev.inventory(self.work)
        (self.work/'large').write_text('1234')
        with patch.object(self.ev,'MAX_ARTIFACT_BYTES',3),self.assertRaises(ValueError):
            self.ev.capture(self.work,self.out,baseline)
        (self.work/'large').unlink();(self.work/'escape').symlink_to(self.base)
        with self.assertRaises(ValueError): self.ev.inventory(self.work)
        (self.work/'escape').unlink();after=self.ev.inventory(self.work)
        with patch.object(self.ev,'inventory',side_effect=[after,after+[dict(path='racy')]]),self.assertRaises(ValueError):
            self.ev.capture(self.work,self.out,baseline)
        self.assertTrue(self.work.exists())
    def test_archive_dry_run_and_explicit_verified_prune(self):
        from unittest.mock import patch
        self.cleaned_local();destination=self.base/'archives'/'evidence.tar.gz'
        plan=self.ev.archive(self.local,destination,delete_remote=True)
        self.assertTrue(plan['dryRun']);self.assertFalse(destination.exists());self.assertTrue(self.out.exists())
        def remote(host,run,args,timeout,transport='wsl'):
            return self.ev.cleanup_remote(run,'run-test',args[args.index('--manifest-sha')+1],args[args.index('--archive-sha')+1])
        with patch.object(self.ev,'remote_call',side_effect=remote):
            result=self.ev.archive(self.local,destination,apply=True,delete_remote=True)
        self.assertTrue(destination.is_file());self.assertFalse(self.out.exists())
        self.assertEqual(result['remoteCleanup']['state'],'archived')
        self.assertTrue((self.local/'result.json').exists());self.assertTrue((self.run/'archive.json').exists())
    def test_archive_failure_never_prunes_remote_evidence(self):
        from unittest.mock import patch
        self.cleaned_local()
        with patch.object(self.ev.tarfile,'open',side_effect=OSError('injected archive failure')):
            with self.assertRaises(OSError): self.ev.archive(self.local,self.base/'broken.tar.gz',apply=True,delete_remote=True)
        self.assertTrue(self.out.exists());self.assertFalse((self.run/'archive.json').exists())
        (self.local/'result.json').write_text('{}')
        with self.assertRaises(ValueError): self.ev.archive(self.local,self.base/'tampered.tar.gz',apply=True,delete_remote=True)
        self.assertTrue(self.out.exists())
    def test_corrupt_archive_readback_never_prunes_remote_evidence(self):
        from unittest.mock import patch
        from contextlib import contextmanager
        import tarfile
        self.cleaned_local();real_open=tarfile.open
        @contextmanager
        def corrupted(path,mode,**options):
            with real_open(path,mode,**options) as bundle: yield bundle
            if mode=='w:gz': Path(path).write_bytes(b'corrupted archive')
        with patch.object(self.ev.tarfile,'open',side_effect=corrupted),patch.object(self.ev,'remote_call') as remote:
            with self.assertRaises(tarfile.TarError): self.ev.archive(self.local,self.base/'corrupt.tar.gz',apply=True,delete_remote=True)
            remote.assert_not_called()
        self.assertTrue(self.out.exists());self.assertFalse((self.base/'corrupt.tar.gz').exists())

    def test_archive_without_prune_retains_remote(self):
        self.cleaned_local();self.ev.archive(self.local,self.base/'retained.tar.gz',apply=True)
        self.assertTrue(self.out.exists())

    def mock_wrapper(self, *, fail_transfer=False, keep=False, code=None, timeout_seconds=None, extra_env=None, expect_run=True, extra_args=()):
        import shutil
        before=set((self.base/'recovered').glob('*/request.json'))
        bins=self.base/'mock-bin';bins.mkdir(exist_ok=True)
        remote=self.base/'mock-remote';remote.mkdir(exist_ok=True)
        ssh=bins/'ssh';ssh.write_text('#!'+sys.executable+'\nimport os,sys,subprocess\ns=sys.stdin.read()\nif s.startswith("getent passwd") or (s.startswith("python3 -c ") and "pwd.getpwuid" in s):\n print(os.environ["MOCK_REMOTE"])\nelse:\n sys.exit(subprocess.run(["bash","-s"],input=s,text=True).returncode)\n');ssh.chmod(0o755)
        rs=bins/'rsync';rs.write_text('#!'+sys.executable+'\nimport os,sys,subprocess,shutil\na=[];it=iter(sys.argv[1:])\nfor v in it:\n if v=="-e": next(it);continue\n if v.startswith("--rsync-path="):continue\n a.append(v.removeprefix("must-not-connect.invalid:"))\nif os.environ.get("MOCK_EVIDENCE_FAIL")=="1" and "/evidence/" in a[-2]:\n shutil.copyfile(a[-2]+"result.json",a[-1]+"result.json");sys.exit(23)\nsys.exit(subprocess.run([os.environ["REAL_RSYNC"]]+a).returncode)\n');rs.chmod(0o755)
        env=dict(os.environ,PATH=str(bins)+':'+os.environ['PATH'],MOCK_REMOTE=str(remote.resolve()),REAL_RSYNC=shutil.which('rsync'),OFFLOAD_HOME=str(self.base/'recovered'),OFFLOAD_HOST='must-not-connect.invalid',OFFLOAD_KEEP_WORK='1' if keep else '0',MOCK_EVIDENCE_FAIL='1' if fail_transfer else '0',OFFLOAD_MIN_FREE_GB='0')
        env.update(extra_env or {})
        # The C: probe reads this fixture's own volume instead of WSL's /mnt/c.
        shell=self.base/'offload';shell.write_text(SHELL.read_text().replace('POOL_LOCK=/tmp/offload.lock','POOL_LOCK='+str(self.base/'wrapper.lock')).replace("'/mnt/c'",repr(str(self.base))))
        for name in ('offload-job.py','offload-evidence.py'): shutil.copy(RUNNER.with_name(name),self.base/name)
        fixture_runner=self.base/'offload-job.py';runner_text=fixture_runner.read_text()
        if not sys.platform.startswith('linux'):
            # Transport/receipt tests mock only the kernel capability on macOS.
            # Actual descendant termination controls below run only on Linux.
            runner_text=runner_text.replace('boundary = ProcessBoundary()', 'boundary = type("FixtureBoundary", (), {"available": True, "detail": "mock boundary for transport protocol only", "quiesce": lambda self: True})()')
        if timeout_seconds is not None:
            runner_text=runner_text.replace('POOL_TIMEOUT_SECONDS = 60 * 60','POOL_TIMEOUT_SECONDS = '+str(timeout_seconds))
        fixture_runner.write_text(runner_text)
        command=code or 'from pathlib import Path; Path("generated").write_text("command output"); print("complete log")'
        response=subprocess.run(['bash',str(shell),'--label','recovery test','--owner','runner/test','--session','test-session','--install','',*extra_args,'--',sys.executable,'-c',command],cwd=self.work,env=env,capture_output=True,text=True,timeout=25)
        results=sorted(set((self.base/'recovered').glob('*/request.json'))-before)
        if not expect_run:
            self.assertEqual(results,[],response.stderr); return response,None,env
        self.assertEqual(len(results),1,response.stderr)
        return response,results[0].parent,env
    def test_wrapper_preserves_timeout_124_when_recovery_cannot_seal(self):
        response,local,env=self.mock_wrapper(timeout_seconds=1,code='import time; time.sleep(3)')
        self.assertEqual(response.returncode,124,response.stderr)
        request=self.ev.read_json(local/'request.json');remote=Path(request['out'])
        result=self.ev.read_json(remote/'result.json');self.assertEqual(result['status'],'timeout')
        self.assertEqual(result['exitCode'],124);self.assertFalse((remote/'complete.json').exists())
        self.assertTrue(Path(request['root']).exists());self.assertFalse((local/'receipt.json').exists())
        # One remote check resolves an unsealed entry whose runner has exited.
        state=self.ev.read_json(local/'.recovery.json')
        self.assertEqual(state['state'],'lost',state);self.assertIn('never sealed (status timeout)',state['reason'])

    def test_partial_transfer_retains_work_and_retry_never_reexecutes_command(self):
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True)
        self.assertNotEqual(response.returncode,0)
        request=self.ev.read_json(local/'request.json');work=Path(request['root'])
        self.assertTrue(work.exists());self.assertFalse((local/'receipt.json').exists())
        state=self.ev.read_json(local/'.recovery.json');self.assertEqual(state['state'],'pending')
        self.assertEqual(state['phase'],'fetch');self.assertEqual(state['history'][-1]['state'],'failed')
        env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env): answer=self.ev.retry(local.parent,'must-not-connect.invalid',2)
        self.assertEqual(answer['attempted'],1);self.assertFalse(work.exists())
        self.assertEqual((local/'artifacts/generated').read_text(),'command output')
        self.assertEqual((local/'command.log').read_text().count('complete log'),1)
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'done')
    def test_recovered_receipt_cleanup_failure_stays_pending_then_retries(self):
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True)
        env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env),patch.object(self.ev,'remote_call',side_effect=RuntimeError('injected connection loss')):
            with self.assertRaises(RuntimeError): self.ev.recover(local,'must-not-connect.invalid',self.ev.read_json(local/'.recovery.json')['remoteRun'])
        self.assertTrue((local/'receipt.json').exists())
        state=self.ev.read_json(local/'.recovery.json');self.assertEqual(state['state'],'pending')
        self.assertIn('connection loss',state['error']);self.assertTrue(Path(state['remoteRun'],'work').exists())
        with patch.dict(os.environ,env): self.ev.retry(local.parent,'must-not-connect.invalid',2)
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'done')
    # Dead recoveries end. One plant per measured class:
    # A remote run gone, B remote never sealed, C local .keep pin; plus controls.
    def set_recovery(self, local, **changes):
        state=self.ev.read_json(local/'.recovery.json');state.update(changes)
        self.ev.atomic_json(local/'.recovery.json',state);return state
    def test_class_a_remote_run_gone_is_lost_after_one_check(self):
        import shutil
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True)
        state=self.ev.read_json(local/'.recovery.json')
        # A failed transfer alone is not proof: the remote is still sealed, so it stays pending.
        self.assertEqual(state['state'],'pending',state)
        run=Path(state['remoteRun'])
        with open(run.parent/'pruned.jsonl','a') as ledger:
            ledger.write(json.dumps(dict(id=local.name,reason='age',prunedAt=1793559951.6,status='passed'))+'\n')
        shutil.rmtree(run)
        env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env):
            self.assertEqual(self.ev.retry(local.parent,'must-not-connect.invalid',2)['attempted'],1)
            state=self.ev.read_json(local/'.recovery.json')
            self.assertEqual(state['state'],'lost',state)
            self.assertTrue(state['reason'].startswith('remote run gone (remote prune: age, 2026-'),state['reason'])
            self.assertFalse(state['remote']['exists']);self.assertEqual(state['history'][-1]['state'],'lost')
            self.assertEqual(self.ev.retry(local.parent,'must-not-connect.invalid',2)['attempted'],0)
            self.assertEqual(self.ev.recover(local,'must-not-connect.invalid',str(run))['state'],'lost')
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['attempts'],state['attempts'])
    def test_class_b_unsealed_remote_is_lost_only_when_no_runner_can_seal_it(self):
        import fcntl
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(timeout_seconds=1,code='import time; time.sleep(3)')
        request=self.ev.read_json(local/'request.json');remote=Path(request['out'])
        self.assertFalse((remote/'complete.json').exists())
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'lost')
        self.set_recovery(local,state='pending')
        with patch.dict(os.environ,env):
            with open(remote/'.runner.lock') as runner:
                fcntl.flock(runner,fcntl.LOCK_EX)
                self.ev.retry(local.parent,'must-not-connect.invalid',2)
            state=self.ev.read_json(local/'.recovery.json')
            self.assertEqual(state['state'],'pending',state)
            owners=Path(request['lock']+'.owners');owners.mkdir(exist_ok=True)
            (owners/(local.name+'.json')).write_text(json.dumps(dict(id=local.name,pid=os.getpid())))
            self.ev.retry(local.parent,'must-not-connect.invalid',2)
            self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'pending')
            (owners/(local.name+'.json')).unlink()
            self.ev.retry(local.parent,'must-not-connect.invalid',2)
        state=self.ev.read_json(local/'.recovery.json')
        self.assertEqual(state['state'],'lost',state);self.assertEqual(state['remote']['runnerLock'],'free')
        self.assertTrue(Path(request['root']).exists())   # lost never deletes remote work
    def test_class_c_pinned_local_receipt_verifies_and_recovers(self):
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True)
        (local/'.keep').touch();env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env): self.ev.retry(local.parent,'must-not-connect.invalid',2)
        state=self.ev.read_json(local/'.recovery.json')
        self.assertEqual(state['state'],'done',state);self.assertTrue((local/'receipt.json').is_file())
        self.assertTrue((local/'.keep').exists());self.ev.verify(local,local.name)
    def test_reachable_pending_recovers_and_unconfirmed_loss_stays_pending(self):
        import shutil
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True)
        with patch.dict(os.environ,env): self.ev.retry(local.parent,'must-not-connect.invalid',2)   # transfer still failing
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'pending')
        saved=self.base/'saved-run';run=Path(self.ev.read_json(local/'.recovery.json')['remoteRun'])
        shutil.copytree(run,saved,symlinks=True);shutil.rmtree(run)
        with patch.dict(os.environ,env),patch.object(self.ev,'remote_probe',side_effect=RuntimeError('injected: remote host unreachable')):
            self.ev.retry(local.parent,'must-not-connect.invalid',2)
        state=self.ev.read_json(local/'.recovery.json')
        self.assertEqual(state['state'],'pending',state);self.assertIn('remote host unreachable',state['probeError'])
        saved.rename(run);env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env): self.ev.retry(local.parent,'must-not-connect.invalid',2)
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'done')
    def test_dead_recoveries_stop_starving_live_ones(self):
        import shutil
        from unittest.mock import patch
        dead=[]
        for _ in range(2):
            response,local,env=self.mock_wrapper(fail_transfer=True)
            shutil.rmtree(self.ev.read_json(local/'.recovery.json')['remoteRun']);dead.append(local)
        response,pinned,env=self.mock_wrapper(fail_transfer=True);(pinned/'.keep').touch()
        response,live,env=self.mock_wrapper(fail_transfer=True)
        for at,local in enumerate(dead+[pinned,live],1): self.set_recovery(local,at=at)
        env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env):
            self.ev.retry(live.parent,'must-not-connect.invalid',2)
            self.ev.retry(live.parent,'must-not-connect.invalid',2)
            self.assertEqual(self.ev.retry(live.parent,'must-not-connect.invalid',2)['attempted'],0)
        self.assertEqual([self.ev.read_json(l/'.recovery.json')['state'] for l in dead+[pinned,live]],['lost','lost','done','done'])
    def test_recovery_with_verified_receipt_ends_done_when_remote_is_gone(self):
        import shutil
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True);env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env),patch.object(self.ev,'remote_call',side_effect=RuntimeError('injected connection loss')):
            with self.assertRaises(RuntimeError): self.ev.recover(local,'must-not-connect.invalid',self.ev.read_json(local/'.recovery.json')['remoteRun'])
        self.assertTrue((local/'receipt.json').exists())
        shutil.rmtree(self.ev.read_json(local/'.recovery.json')['remoteRun'])
        with patch.dict(os.environ,env): self.ev.retry(local.parent,'must-not-connect.invalid',2)
        state=self.ev.read_json(local/'.recovery.json')
        self.assertEqual((state['state'],state['cleanup']['state']),('done','remote already gone'),state)
    def test_wrapper_keep_and_env_pin_from_creation(self):
        for options,extra in ((['--keep'],{}),([],dict(OFFLOAD_PIN='1'))):
            response,local,env=self.mock_wrapper(extra_args=options,extra_env=extra)
            self.assertEqual(response.returncode,0,response.stderr)
            self.assertTrue((local/'.keep').is_file())
            self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'done')
            self.ev.verify(local,local.name)
        answer=self.ev.prune(self.base/'recovered',now=time.time()+86400,environ=dict(OFFLOAD_KEEP_DAYS='0'))
        self.assertEqual(answer['pruned'],0,answer)
        response,local,env=self.mock_wrapper()
        self.assertFalse((local/'.keep').exists())
    def test_retry_bounds_and_excludes_other_hosts_legacy_and_retained(self):
        from unittest.mock import patch
        home=self.base/'pending';home.mkdir()
        for i in range(6):
            out=home/('run'+str(i));out.mkdir()
            self.ev.atomic_json(out/'.recovery.json',dict(protocol=1 if i!=5 else 0,id=out.name,
                host='other' if i==3 else 'must-not-connect.invalid',state='retained' if i==4 else 'pending',remoteRun='exact-'+str(i)))
        with patch.object(self.ev,'recover') as recover:
            self.assertEqual(self.ev.retry(home,'must-not-connect.invalid',2)['attempted'],2)
            self.assertEqual(recover.call_count,2)
            self.assertEqual([call.args[2] for call in recover.call_args_list],['exact-0','exact-1'])
    def test_retry_failures_rotate_so_later_pending_runs_are_attempted(self):
        from unittest.mock import patch
        home=self.base/'rotating';home.mkdir()
        for i in range(3):
            out=home/('run'+str(i));out.mkdir()
            self.ev.atomic_json(out/'.recovery.json',dict(protocol=1,id=out.name,host='must-not-connect.invalid',state='pending',remoteRun='exact-'+str(i),at=0))
        calls=[]
        def recovery(out,host,remote,keep,timeout):
            calls.append(out.name)
            path=out/'.recovery.json';state=self.ev.read_json(path)
            state['at']=100+len(calls)
            if out.name=='run2': state['state']='done'
            self.ev.atomic_json(path,state)
            if out.name!='run2': raise RuntimeError('permanent injected failure')
            return state
        with patch.object(self.ev,'recover',side_effect=recovery):
            self.assertEqual(self.ev.retry(home,'must-not-connect.invalid',2)['attempted'],2)
            self.assertEqual(calls,['run0','run1'])
            self.assertEqual(self.ev.retry(home,'must-not-connect.invalid',2)['attempted'],2)
        self.assertEqual(calls,['run0','run1','run2','run0'])
        self.assertEqual(self.ev.read_json(home/'run2'/'.recovery.json')['state'],'done')
    def test_retry_invalid_timestamps_have_safe_deterministic_order(self):
        from unittest.mock import patch
        home=self.base/'timestamps';home.mkdir()
        times=[None,'invalid',float('nan'),float('inf'),True,-3,10**400]
        for i,value in enumerate(times):
            out=home/('run'+str(i));out.mkdir()
            state=dict(protocol=1,id=out.name,host='must-not-connect.invalid',state='pending',remoteRun='exact-'+str(i))
            if value is not None: state['at']=value
            self.ev.atomic_json(out/'.recovery.json',state)
        out=home/'run7';out.mkdir()
        self.ev.atomic_json(out/'.recovery.json',dict(protocol=1,id=out.name,host='must-not-connect.invalid',state='pending',remoteRun='exact-7',at=1))
        with patch.object(self.ev,'recover') as recovery:
            self.assertEqual(self.ev.retry(home,'must-not-connect.invalid',2)['attempted'],2)
            self.assertEqual([call.args[0].name for call in recovery.call_args_list],['run0','run1'])

    def test_unreadable_inventory_is_not_an_empty_success(self):
        from unittest.mock import patch
        def denied(root,**options):
            options['onerror'](PermissionError('injected unreadable directory'))
            return []
        with patch.object(self.ev.os,'walk',side_effect=denied),self.assertRaises(PermissionError):
            self.ev.inventory(self.work)

    def test_wrapper_default_cleanup_only_after_full_recovery(self):
        response,local,env=self.mock_wrapper()
        self.assertEqual(response.returncode,0,response.stderr+response.stdout)
        self.assertTrue((local/'receipt.json').is_file());self.assertTrue((local/'artifacts/generated').is_file())
        request=self.ev.read_json(local/'request.json');self.assertFalse(Path(request['root']).exists())
        self.assertTrue(Path(request['out']).exists())
    def test_pending_recovery_explicit_keep_work_is_honored(self):
        from unittest.mock import patch
        response,local,env=self.mock_wrapper(fail_transfer=True)
        state=self.ev.read_json(local/'.recovery.json');env['MOCK_EVIDENCE_FAIL']='0'
        with patch.dict(os.environ,env): result=self.ev.recover(local,'must-not-connect.invalid',state['remoteRun'],keep=True)
        self.assertEqual(result['state'],'retained');self.assertTrue(result['keepWork'])
        self.assertTrue(Path(state['remoteRun'],'work').exists());self.assertTrue((local/'receipt.json').exists())

    def test_wrapper_keep_work_retains_exact_run(self):
        response,local,env=self.mock_wrapper(keep=True)
        self.assertEqual(response.returncode,0,response.stderr+response.stdout)
        self.assertTrue(Path(self.ev.read_json(local/'request.json')['root']).exists())
        self.assertEqual(self.ev.read_json(local/'.recovery.json')['state'],'retained')
    def test_command_symlink_escape_prevents_cleanup(self):
        response,local,env=self.mock_wrapper(code='from pathlib import Path; Path("escape").symlink_to("/tmp")')
        self.assertNotEqual(response.returncode,0)
        self.assertTrue(Path(self.ev.read_json(local/'request.json')['root']).exists())
        result=self.ev.read_json(local/'result.json');self.assertFalse(result['cleanupEligible'])
        self.assertIn('escapes',result['captureError'])

    def seed_job(self, home, when, status='passed', size=0, name=None, **extra):
        import uuid
        name = name or time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(when)) + '-' + uuid.uuid4().hex
        out = home/name; out.mkdir(parents=True)
        result = dict(id=name, status=status, exitCode=0 if status == 'passed' else 1, finished=when,
                      identity=dict(label='seed', owner='runner/test', sessionId='s-1', project='p', machine='m'), **extra)
        self.ev.atomic_json(out/'result.json', result)
        if size: (out/'artifacts.bin').write_bytes(b'x' * size)
        return out
    def test_prune_terminal_old_and_keeps_recent_active_pinned_foreign(self):
        import fcntl
        home = self.base/'state'; now = time.time(); day = 86400
        old = self.seed_job(home, now - 5*day)
        old_failed = self.seed_job(home, now - 4*day, status='failed')
        recent = self.seed_job(home, now - 1*day)
        running = self.seed_job(home, now - 9*day, status='running')
        locked = self.seed_job(home, now - 9*day); (locked/'.runner.lock').touch()
        pinned = self.seed_job(home, now - 9*day); (pinned/'.keep').touch()
        pending = self.seed_job(home, now - 9*day)
        self.ev.atomic_json(pending/'.recovery.json', dict(protocol=1, id=pending.name, state='pending'))
        recovered = self.seed_job(home, now - 9*day)
        self.ev.atomic_json(recovered/'.recovery.json', dict(protocol=1, id=recovered.name, state='done'))
        foreign = self.seed_job(home, now - 30*day, name='cleanup-protocol-validation-20261016')
        no_result = home/('20261001T000000Z-'+'0'*32); no_result.mkdir()
        current = self.seed_job(home, now - 9*day)
        with open(locked/'.runner.lock') as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            answer = self.ev.prune(home, keep_id=current.name, now=now, environ={})
        self.assertEqual(answer['errors'], [], answer)
        self.assertEqual(answer['pruned'], 3)
        for path in (old, old_failed, recovered): self.assertFalse(path.exists(), path.name)
        for path in (recent, running, locked, pinned, pending, foreign, no_result, current):
            self.assertTrue(path.is_dir(), path.name)
        self.assertEqual(sorted(p.name for p in home.iterdir() if p.name.startswith('.pruning-')), [])
        # Released lock: the same record is now eligible.
        self.assertEqual(self.ev.prune(home, keep_id=current.name, now=now, environ={})['pruned'], 1)
        self.assertFalse(locked.exists())
    def test_prune_receipt_records_identity_and_result_hash(self):
        import hashlib
        home = self.base/'state'; now = time.time()
        old = self.seed_job(home, now - 10*86400, size=1000)
        (old/'complete.json').write_text(json.dumps(dict(manifestSha256='m'*64)))
        expected = hashlib.sha256((old/'result.json').read_bytes()).hexdigest()
        answer = self.ev.prune(home, now=now, environ={})
        self.assertEqual(answer['pruned'], 1); self.assertGreaterEqual(answer['freed'], 1000)
        lines = (home/'pruned.jsonl').read_text().splitlines(); self.assertEqual(len(lines), 1)
        row = json.loads(lines[0])
        self.assertEqual((row['id'], row['label'], row['owner'], row['sessionId'], row['project']), (old.name, 'seed', 'runner/test', 's-1', 'p'))
        self.assertEqual((row['status'], row['exitCode'], row['reason']), ('passed', 0, 'age'))
        self.assertEqual(row['resultSha256'], expected); self.assertEqual(row['manifestSha256'], 'm'*64)
    def test_prune_size_cap_removes_oldest_terminal_first(self):
        home = self.base/'state'; now = time.time(); hour = 3600
        jobs = [self.seed_job(home, now - (10-i)*hour, size=400_000) for i in range(5)]
        pinned = self.seed_job(home, now - 20*hour, size=400_000); (pinned/'.keep').touch()
        # Cap ~1.3 MB over ~2.4 MB of recent jobs: the two oldest unpinned go.
        answer = self.ev.prune(home, now=now, environ=dict(OFFLOAD_KEEP_GB=str(1_300_000 / 1024**3)))
        self.assertEqual(answer['errors'], [])
        self.assertEqual([j.exists() for j in jobs], [False, False, False, True, True])
        self.assertTrue(pinned.exists())
        self.assertLessEqual(answer['total'], 1_300_000)
        reasons = [json.loads(l)['reason'] for l in (home/'pruned.jsonl').read_text().splitlines()]
        self.assertEqual(reasons, ['cap', 'cap', 'cap'])
    def test_prune_size_cap_spares_receipts_younger_than_floor(self):
        home = self.base/'state'; now = time.time()
        old = self.seed_job(home, now - 2*3600, status='failed', size=400_000)
        fresh = [self.seed_job(home, now - 120, status='failed', size=400_000) for _ in range(2)]
        answer = self.ev.prune(home, now=now, environ=dict(OFFLOAD_KEEP_GB=str(1000 / 1024**3)))
        self.assertEqual(answer['errors'], [])
        self.assertFalse(old.exists()); self.assertTrue(all(f.exists() for f in fresh))
        self.assertGreater(answer['total'], 1000)   # the floor wins over the cap, by design
    def test_prune_takes_lost_recoveries_by_age_only(self):
        home = self.base/'state'; now = time.time(); day = 86400
        def lost(when, pin=False):
            name = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(when)) + '-' + os.urandom(16).hex()
            out = home/name; out.mkdir(parents=True); (out/'request.json').write_text('{}')
            self.ev.atomic_json(out/'.recovery.json', dict(protocol=1, id=name, state='lost', reason='remote run gone'))
            if pin: (out/'.keep').touch()
            return out
        old, young, pinned = lost(now - 5*day), lost(now - 1*day), lost(now - 5*day, pin=True)
        pending = lost(now - 5*day); self.ev.atomic_json(pending/'.recovery.json', dict(protocol=1, id=pending.name, state='pending'))
        answer = self.ev.prune(home, now=now, environ={})
        self.assertEqual(answer['pruned'], 1, answer); self.assertFalse(old.exists())
        for path in (young, pinned, pending): self.assertTrue(path.exists(), path.name)
        row = json.loads((home/'pruned.jsonl').read_text())
        self.assertEqual((row['id'], row['status'], row['reason']), (old.name, 'lost', 'age'))
    def test_prune_window_env_and_invalid_limits(self):
        home = self.base/'state'; now = time.time()
        job = self.seed_job(home, now - 2*86400)
        self.assertEqual(self.ev.prune(home, now=now, environ={})['pruned'], 0)
        for bad in (dict(OFFLOAD_KEEP_DAYS='abc'), dict(OFFLOAD_KEEP_DAYS='-1'), dict(OFFLOAD_KEEP_GB='0')):
            with self.assertRaises(ValueError): self.ev.prune(home, now=now, environ=bad)
            self.assertTrue(job.exists())
        self.assertEqual(self.ev.prune(home, now=now, environ=dict(OFFLOAD_KEEP_DAYS='1'))['pruned'], 1)
    def test_prune_cli_touches_nothing_else(self):
        home = self.base/'state'; now = time.time()
        old = self.seed_job(home, now - 10*86400); recent = self.seed_job(home, now)
        r = subprocess.run(['bash', str(SHELL), '--prune'], env=dict(os.environ, OFFLOAD_HOME=str(home),
            OFFLOAD_HOST='must-not-connect.invalid'), capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('1 dirs pruned', r.stderr)
        self.assertFalse(old.exists()); self.assertTrue(recent.exists())
        self.assertEqual(sorted(p.name for p in home.iterdir() if not p.name.startswith('.')), sorted([recent.name, 'pruned.jsonl']))
        r = subprocess.run(['bash', str(SHELL), '--prune', '--', 'true'], env=dict(os.environ, OFFLOAD_HOME=str(home)),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 2)
    def test_wrapper_prunes_after_job_and_prune_error_keeps_exit(self):
        home = self.base/'recovered'
        old = self.seed_job(home, time.time() - 10*86400)
        response, local, env = self.mock_wrapper(extra_env=dict(OFFLOAD_KEEP_DAYS='not-a-number'))
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertIn('prune failed; job result unchanged', response.stderr)
        self.assertTrue(old.exists())
    def test_wrapper_prune_keeps_current_job_under_tiny_cap(self):
        home = self.base/'recovered'
        old = self.seed_job(home, time.time() - 10*86400)
        response, local, env = self.mock_wrapper(extra_env=dict(OFFLOAD_KEEP_GB='0.000000001'))
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertIn('offload prune: 1 dirs pruned', response.stderr)
        self.assertFalse(old.exists()); self.assertTrue((local/'result.json').exists())

    # Remote retention uses the runs/<id>/evidence layout.
    def seed_remote(self, runs, when, status='passed', size=0, name=None):
        import uuid
        name = name or time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(when)) + '-' + uuid.uuid4().hex
        run = runs/name; (run/'evidence').mkdir(parents=True); (run/'work').mkdir()
        self.ev.atomic_json(run/'evidence'/'result.json', dict(id=name, status=status, exitCode=0 if status == 'passed' else 1,
            finished=when, identity=dict(label='seed', owner='runner/test', sessionId='s-1', project='p', machine='m')))
        if size: (run/'work'/'big.bin').write_bytes(b'x' * size)
        return run
    def remote_prune(self, runs, **kw):
        kw.setdefault('lock', str(self.base/'pool.lock')); kw.setdefault('force', True)
        return self.ev.prune(runs, remote=True, environ=kw.pop('environ', {}), **kw)
    def test_remote_prune_keeps_recent_active_locked_pinned_and_current(self):
        import fcntl
        runs = self.base/'prune-remote'/'offload'/'runs'; now = time.time(); day = 86400
        old = self.seed_remote(runs, now - 5*day)
        old_failed = self.seed_remote(runs, now - 4*day, status='failed')
        recent = self.seed_remote(runs, now - 1*day)
        running = self.seed_remote(runs, now - 9*day, status='running')
        registered = self.seed_remote(runs, now - 9*day)
        owners = Path(str(self.base/'pool.lock') + '.owners'); owners.mkdir()
        (owners/(registered.name+'.json')).write_text(json.dumps(dict(id=registered.name, pid=os.getpid())))
        dead_owner = self.seed_remote(runs, now - 9*day)
        (owners/(dead_owner.name+'.json')).write_text(json.dumps(dict(id=dead_owner.name, pid=2**22+7)))
        locked = self.seed_remote(runs, now - 9*day); (locked/'evidence'/'.runner.lock').touch()
        pinned = self.seed_remote(runs, now - 9*day); (pinned/'.keep').touch()
        dead_upload = runs/(time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now - 9*day)) + '-' + 'a'*32); (dead_upload/'work').mkdir(parents=True)
        uploading = runs/(time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now - 600)) + '-' + 'c'*32); (uploading/'work').mkdir(parents=True)
        dead_runner_young = self.seed_remote(runs, now - 1*day, status='running')
        live_runner = self.seed_remote(runs, now - 9*day, status='running'); (live_runner/'evidence'/'.runner.lock').touch()
        archived = runs/(time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now - 9*day)) + '-' + 'b'*32); archived.mkdir()
        self.ev.atomic_json(archived/'archive.json', dict(id=archived.name, at=now - 8*day, manifestSha256='m'*64))
        current = self.seed_remote(runs, now - 9*day)
        with open(locked/'evidence'/'.runner.lock') as holder, open(live_runner/'evidence'/'.runner.lock') as runner:
            fcntl.flock(holder, fcntl.LOCK_EX); fcntl.flock(runner, fcntl.LOCK_EX)
            answer = self.remote_prune(runs, keep_id=current.name, now=now)
        self.assertEqual(answer['errors'], [], answer)
        gone = (old, old_failed, dead_owner, archived, running, dead_upload)
        self.assertEqual(answer['pruned'], len(gone))
        for path in gone: self.assertFalse(path.exists(), path.name)
        for path in (recent, registered, locked, pinned, uploading, dead_runner_young, live_runner, current):
            self.assertTrue(path.is_dir(), path.name)
        rows = [json.loads(l) for l in (runs/'pruned.jsonl').read_text().splitlines()]
        self.assertEqual(sorted(r['id'] for r in rows), sorted(p.name for p in gone))
        self.assertEqual({r['id']: r['reason'] for r in rows if r['reason'] != 'age'},
                         {running.name: 'abandoned', dead_upload.name: 'abandoned'})
        self.assertIn('m'*64, [r.get('manifestSha256') for r in rows])
    def test_remote_prune_cap_oldest_first_skips_grace_and_dry_run_touches_nothing(self):
        runs = self.base/'prune-remote'/'offload'/'runs'; now = time.time(); hour = 3600
        jobs = [self.seed_remote(runs, now - (10-i)*hour, size=400_000) for i in range(4)]
        stuck = self.seed_remote(runs, now - 20*hour, status='running', size=400_000)  # dead runner: age rule only
        fresh = self.seed_remote(runs, now - 600, size=400_000)  # finished 10 min ago: owner may still recover
        environ = dict(OFFLOAD_REMOTE_KEEP_GB=str(100_000 / 1024**3))
        plan = self.remote_prune(runs, now=now, environ=environ, dry_run=True)
        self.assertEqual([p[0] for p in plan['plan']], [j.name for j in jobs])
        self.assertEqual({p[1] for p in plan['plan']}, {'cap'})
        self.assertIn((fresh.name, 'within window'), [k[:2] for k in plan['kept']])
        self.assertTrue(all(j.exists() for j in jobs))
        self.assertEqual(sorted(p.name for p in runs.iterdir()), sorted(p.name for p in jobs + [fresh, stuck]))
        self.assertIn((stuck.name, 'not terminal (within window)'), [k[:2] for k in plan['kept']])
        answer = self.remote_prune(runs, now=now, environ=environ)
        self.assertEqual(answer['pruned'], 4); self.assertTrue(fresh.exists()); self.assertTrue(stuck.exists())
    def test_remote_prune_defers_under_exclusive_barrier_and_throttles(self):
        import fcntl
        runs = self.base/'prune-remote'/'offload'/'runs'; now = time.time()
        old = self.seed_remote(runs, now - 9*86400)
        with open(self.base/'pool.lock', 'w') as barrier:
            fcntl.flock(barrier, fcntl.LOCK_EX)
            answer = self.remote_prune(runs, now=now)
        self.assertIn('exclusive', answer['deferred']); self.assertTrue(old.exists())
        self.assertEqual(self.remote_prune(runs, now=now)['pruned'], 1)
        again = self.seed_remote(runs, now - 9*86400)
        self.assertIn('min ago', self.remote_prune(runs, now=time.time(), force=False)['deferred'])
        self.assertTrue(again.exists())
        elsewhere = self.base/'elsewhere'/'runs'; elsewhere.mkdir(parents=True)
        with self.assertRaises(ValueError): self.remote_prune(elsewhere, now=now)
    def test_remote_prune_caches_terminal_sizes_and_drops_them_on_change(self):
        runs = self.base/'prune-remote'/'offload'/'runs'; now = time.time()
        job = self.seed_remote(runs, now - 3600, size=1000)
        first = self.remote_prune(runs, now=now)
        cached = json.loads((runs/'.sizes.json').read_text())
        self.assertGreaterEqual(cached[job.name][1], 1000)
        # Same key: the cached size is used without re-walking (an in-place append is not seen).
        with open(job/'work'/'big.bin', 'ab') as grow: grow.write(b'x' * 5000)
        self.assertLess(self.remote_prune(runs, now=now, dry_run=True)['total'], first['total'] + 5000)
        # Losing work/ (the owner's cleanup) changes the key: re-measured.
        import shutil; shutil.rmtree(job/'work')
        self.assertLess(self.remote_prune(runs, now=now, dry_run=True)['total'], 1000)
    def test_wrapper_prunes_offload_runs_after_job_and_keeps_current(self):
        runs = self.base/'mock-remote'/'offload'/'runs'
        old = self.seed_remote(runs, time.time() - 10*86400)
        response, local, env = self.mock_wrapper()
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertIn('offload remote prune: 1 dirs pruned', response.stderr)
        self.assertFalse(old.exists()); self.assertTrue((runs/local.name).is_dir())
    def test_wrapper_remote_prune_dry_run_cli(self):
        runs = self.base/'mock-remote'/'offload'/'runs'
        old = self.seed_remote(runs, time.time() - 10*86400); recent = self.seed_remote(runs, time.time())
        response, local, env = self.mock_wrapper()  # leaves the mocks in place; its own prune takes `old`
        old = self.seed_remote(runs, time.time() - 10*86400)
        r = subprocess.run(['bash', str(self.base/'offload'), '--prune', '--remote', '--dry-run'], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('would prune ' + old.name + ' (age', r.stderr)
        self.assertIn('1 dirs would go', r.stderr); self.assertTrue(old.exists()); self.assertTrue(recent.exists())
        r = subprocess.run(['bash', str(self.base/'offload'), '--dry-run'], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 2)
    def test_wrapper_free_space_guard_refuses_then_admits(self):
        response, local, env = self.mock_wrapper(extra_env=dict(OFFLOAD_MIN_FREE_GB='999999999'), expect_run=False)
        self.assertEqual(response.returncode, 2, response.stderr)
        self.assertIn('pruning finished runs on the selected host first', response.stderr)
        self.assertIn('job not admitted', response.stderr)
        self.assertFalse(any((self.base/'mock-remote'/'offload'/'runs').glob('*/work')))
        self.assertEqual(list((self.base/'recovered').iterdir()), [])
        r = subprocess.run(['bash', str(self.base/'offload'), '--label', 'x', '--owner', 'y', '--session', 'z', '--', 'true'],
                           cwd=self.work, env=dict(env, OFFLOAD_MIN_FREE_GB='lots'), capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 2); self.assertIn('not a non-negative number', r.stderr)
        import shutil
        shutil.rmtree(self.base/'mock-bin')
        response, local, env = self.mock_wrapper(extra_env=dict(OFFLOAD_MIN_FREE_GB='0.000001'))
        self.assertEqual(response.returncode, 0, response.stderr); self.assertNotIn('not admitted', response.stderr)

if __name__ == '__main__': unittest.main()
