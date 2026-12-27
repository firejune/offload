#!/usr/bin/env python3
"""One-shot job runner without a resident service."""
import fcntl
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time


_spec = importlib.util.spec_from_file_location('offload_evidence', Path(__file__).with_name('offload-evidence.py'))
evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence)

POOL_SLOTS = 6
LOCAL_POOL_SLOTS = 2
SSH_POOL_SLOTS = 2
SECONDARY_POOL_SLOTS = 4
EXCLUSIVE_TIMEOUT_SECONDS = 15 * 60
POOL_TIMEOUT_SECONDS = 60 * 60

class JobTimeout(BaseException):
    pass

class ProcessBoundary:
    """Linux kernel adoption, not an unchanged-files heuristic, closes a run."""
    def __init__(self):
        self.available = False
        self.detail = 'kernel descendant boundary unavailable on this platform; work retained'
        if not sys.platform.startswith('linux'):
            return
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.prctl.restype = ctypes.c_int
            if libc.prctl(36, ctypes.c_ulong(1), 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), 'PR_SET_CHILD_SUBREAPER')
            value = ctypes.c_int()
            if libc.prctl(37, ctypes.byref(value), 0, 0, 0) != 0 or value.value != 1:
                raise OSError(ctypes.get_errno(), 'PR_GET_CHILD_SUBREAPER did not confirm adoption')
            if not Path('/proc/self/task').is_dir():
                raise RuntimeError('proc task child registry unavailable')
            self.available = True
            self.detail = 'Linux subreaper confirmed; descendant quiescence not yet established'
        except (OSError, RuntimeError, AttributeError) as error:
            self.detail = 'kernel descendant boundary unavailable: ' + str(error)

    def children(self):
        children = set()
        for task in Path('/proc/self/task').iterdir():
            # Any unreadable registry refuses the proof, including a raced task.
            children.update(int(value) for value in (task / 'children').read_text().split())
        return children

    def quiesce(self):
        if not self.available:
            return False
        deadline = time.monotonic() + 5
        while True:
            children = self.children()
            for pid in children:
                try: os.kill(pid, signal.SIGKILL)
                except ProcessLookupError: pass
            while True:
                try:
                    pid, _ = os.waitpid(-1, os.WNOHANG)
                    if pid == 0: break
                except ChildProcessError:
                    break
            if not self.children():
                self.detail = 'Linux subreaper direct-child registry empty after kill/reap'
                return True
            if time.monotonic() >= deadline:
                raise RuntimeError('kernel descendant registry not empty after bounded kill/reap; work retained')
            # Wait only for SIGKILL/reaping; the empty kernel registry is the proof.
            time.sleep(.01)


class DarwinBoundary:
    """macOS has no subreaper, so the proof is narrower than Linux's: after the job's
    own process groups are killed, no process of this user is left in those groups
    or with its cwd or an open file under the work tree (lsof). A descendant that
    left both the group and the tree is not seen. Used for remote macOS jobs."""
    def __init__(self, root, groups):
        self.root = os.path.realpath(root)
        self.groups = groups
        self.available = sys.platform == 'darwin' and shutil.which('lsof') is not None
        self.detail = ('macOS group + lsof boundary; quiescence not yet established' if self.available
                       else 'lsof boundary unavailable on this platform; work retained')

    def holders(self):
        me = os.getpid(); found = set()
        listing = subprocess.run(['ps', '-ax', '-o', 'pid=,pgid='], capture_output=True, text=True, timeout=10)
        if listing.returncode:
            raise RuntimeError('ps failed: ' + listing.stderr.strip())
        for line in listing.stdout.splitlines():
            pid, pgid = (int(v) for v in line.split())
            if pgid in self.groups and pid != me:
                found.add(pid)
        files = subprocess.run(['lsof', '-n', '-P', '-w', '-u', str(os.getuid()), '-F', 'pn'],
                               capture_output=True, text=True, errors='replace', timeout=30)
        # lsof exits 1 when some process vanished mid-scan; an empty listing is the failure.
        if not files.stdout:
            raise RuntimeError('lsof listing empty: ' + files.stderr.strip())
        pid = None; prefix = self.root.rstrip('/') + '/'
        for line in files.stdout.splitlines():
            if line.startswith('p'):
                pid = int(line[1:])
            elif line.startswith('n') and pid not in (None, me):
                name = line[1:]
                if name == self.root or name.startswith(prefix):
                    found.add(pid)
        return found

    def quiesce(self):
        if not self.available:
            return False
        deadline = time.monotonic() + 5
        while True:
            left = self.holders()
            if not left:
                self.detail = 'macOS: no process left in the job groups or under the work tree (ps + lsof)'
                return True
            for pid in left:
                try: os.kill(pid, signal.SIGKILL)
                except ProcessLookupError: pass
            while True:
                try:
                    pid, _ = os.waitpid(-1, os.WNOHANG)
                    if pid == 0: break
                except ChildProcessError:
                    break
            if time.monotonic() >= deadline:
                raise RuntimeError('processes still hold the work tree after bounded kill: '
                                   + ' '.join(map(str, sorted(left))) + '; work retained')
            time.sleep(.1)


def pool_capacity(config):
    if config.get('local'):
        return LOCAL_POOL_SLOTS
    return {'ssh': SSH_POOL_SLOTS, 'secondary': SECONDARY_POOL_SLOTS}.get(config.get('pool'), POOL_SLOTS)


def manifest(root):
    rows = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in ('.git', 'node_modules'))
        for name in sorted(files + [d for d in dirs if Path(base, d).is_symlink()]):
            p = Path(base, name)
            rel = str(p.relative_to(root))
            if p.is_symlink():
                rows.append([rel, 'link', os.readlink(p)])
            elif p.is_file():
                h = hashlib.sha256()
                with p.open('rb') as f:
                    for block in iter(lambda: f.read(1024 * 1024), b''):
                        h.update(block)
                rows.append([rel, oct(p.stat().st_mode & 0o777), h.hexdigest()])
    return sorted(rows)


def describe_wait(config):
    owners = []
    directory = Path(config['lock'] + '.owners')
    if directory.exists():
        for path in directory.glob('*.json'):
            try:
                item = json.loads(path.read_text())
                os.kill(item['pid'], 0)
                owners.append(item)
            except (OSError, ValueError, KeyError):
                continue
    # Older uploaded runners have no registry. Read only their existing evidence.
    if not owners and Path('/proc').exists():
        for path in Path('/proc').glob('[0-9]*/cmdline'):
            try:
                args = path.read_bytes().split(b'\0')
                if not any(a.endswith(b'/offload-job.py') for a in args):
                    continue
                request = next(a.decode() for a in args if a.endswith(b'/request.json'))
                item = json.loads(Path(request).read_text())
                if item['lock'] != config['lock']:
                    continue
                result = json.loads((Path(item['out']) / 'result.json').read_text())
                if result.get('status') == 'running':
                    owners.append(result)
            except (OSError, ValueError, KeyError, StopIteration):
                continue
    pieces = []
    for item in owners:
        minutes = max(0, time.time() - item['started']) / 60
        limit = item.get('timeoutSeconds')
        elapsed = f'{minutes:.1f}/{limit / 60:g} min' if isinstance(limit, (int, float)) and limit > 0 else f'{minutes:.1f} min (limit unknown)'
        command = ' '.join(item.get('command', []))[:160].replace('\n', ' ')
        identity = item.get('identity', {})
        who = ' / '.join(identity.get(k, 'legacy unknown') for k in ('project', 'owner', 'label', 'sessionId', 'machine'))
        pieces.append(f"{item['id']} ({elapsed}, {who}, {command})")
    print('offload: waiting; holders: ' + ('; '.join(pieces) or 'admission/legacy holder metadata unavailable'), flush=True)


def acquire_locks(config):
    """Admission gate prevents new jobs passing a waiting exclusive job.

    The original lock remains the shared/exclusive barrier, so old runners
    taking it exclusively cannot overlap new pooled jobs.
    """
    held = []
    last_notice = 0
    def waiting():
        nonlocal last_notice
        now = time.monotonic()
        if now - last_notice >= 30:
            describe_wait(config); last_notice = now
        time.sleep(.1)
    def acquire(handle, mode):
        while True:
            try:
                fcntl.flock(handle, mode | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                waiting()
    try:
        gate = open(config['lock'] + '.admission', 'a+')
        held.append(gate)
        acquire(gate, fcntl.LOCK_EX)
        exclusive = config.get('exclusive', False)
        capacity = pool_capacity(config)
        slot = None
        if not exclusive:
            announced = False
            while slot is None:
                for index in range(capacity):
                    candidate = open(config['lock'] + '.slot' + str(index), 'a+')
                    try:
                        fcntl.flock(candidate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        candidate.close()
                        continue
                    held.append(candidate); slot = index
                    break
                if slot is None:
                    if not announced:
                        print(f'offload: waiting for one of {capacity} heavy-job slots', flush=True)
                        announced = True
                    waiting()
        barrier = open(config['lock'], 'a+')
        held.append(barrier)
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        acquire(barrier, mode)
        # Never truncate a shared barrier's owner field. Evidence has identity.
        fcntl.flock(gate, fcntl.LOCK_UN); gate.close(); held.remove(gate)
        return held, slot
    except BaseException:
        for handle in reversed(held):
            handle.close()
        raise


def run(config):
    identity = config.get('identity', {})
    required = ('label', 'owner', 'sessionId', 'project', 'machine')
    missing = [key for key in required if not isinstance(identity.get(key), str)
               or not identity[key].strip() or identity[key].strip().lower() in ('unknown', 'none', 'null')
               or any(ord(c) < 32 for c in identity[key])]
    if missing:
        print('offload: required identity: ' + ', '.join(missing), file=sys.stderr)
        return 2
    request = dict(config)
    out = Path(config['out']); out.mkdir(parents=True, exist_ok=True)
    run_guard = (out / '.runner.lock').open('a+')
    try:
        fcntl.flock(run_guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locks, slot = acquire_locks(config)
    except BaseException:
        run_guard.close(); raise
    config = dict(config, poolSlots=1 if config.get('exclusive') else pool_capacity(config), slot=slot)
    held_since = time.monotonic()
    timeout = EXCLUSIVE_TIMEOUT_SECONDS if config.get('exclusive') else POOL_TIMEOUT_SECONDS
    record = dict(config, status='running', started=time.time(), pid=os.getpid(), timeoutSeconds=timeout)
    owners = Path(config['lock'] + '.owners'); owners.mkdir(parents=True, exist_ok=True)
    owner_file = owners / (config['id'] + '.json')
    def save():
        evidence.atomic_json(out / 'result.json', record)
    save()
    owner_file.write_text(json.dumps(record))
    active = None
    baseline = None
    quiescent = False
    # Package managers that hardlink from a shared store (bun's cache, pnpm's
    # store) let one job's edit to an installed file rewrite the store entry
    # every later job links from. Each job gets its own store, removed below.
    install_cache = Path(tempfile.mkdtemp(prefix='offload-install-cache-'))
    job_env = dict(os.environ, GIT_TERMINAL_PROMPT='0',
                   BUN_INSTALL_CACHE_DIR=str(install_cache / 'bun'),
                   npm_config_store_dir=str(install_cache / 'pnpm-store'))
    # A remote job runs on an uploaded snapshot with no .git, so tools that stamp
    # receipts need the commit from the request.
    if config.get('sourceCommit'):
        job_env['OFFLOAD_SOURCE_COMMIT'] = config['sourceCommit']
    groups = []
    seen_groups = set()
    boundary = ProcessBoundary()
    if sys.platform == 'darwin' and config.get('pool') == 'ssh' and not config.get('local'):
        boundary = DarwinBoundary(config['root'], seen_groups)
    def kill_groups():
        while groups:
            pgid = groups.pop()
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    interrupted = []
    def stop(signum, frame):
        kill_groups()
        if signum == signal.SIGALRM:
            raise JobTimeout()
        # One interruption only: Ctrl-C reaches the runner both directly and as the
        # wrapper's forwarded TERM, and a second raise would land inside the cleanup
        # below and skip releasing the locks and sealing the evidence.
        if interrupted:
            return
        interrupted.append(signum)
        raise InterruptedError('signal ' + str(signum))
    # HUP too: a closed terminal reaches the runner directly, and its default action
    # would kill the runner and leave the command's own session running.
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGHUP, stop); signal.signal(signal.SIGALRM, stop)
    def execute(argv, filename):
        nonlocal active, quiescent
        with (out / filename).open('w') as log:
            active = subprocess.Popen(argv, cwd=config['root'], stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, errors='replace',
                                      start_new_session=True, env=job_env)
            groups.append(active.pid); seen_groups.add(active.pid)
            for line in active.stdout:
                log.write(line); log.flush()
                print(line, end='', flush=True)
            rc = active.wait()
            kill_groups()
            try:
                quiescent = boundary.quiesce()
            except (OSError, ValueError, RuntimeError) as error:
                record['containmentError'] = str(error)
                raise
            return rc
    try:
        if sys.platform.startswith('linux') and not boundary.available:
            raise RuntimeError(boundary.detail)
        signal.setitimer(signal.ITIMER_REAL, max(.001, timeout - (time.monotonic() - held_since)))
        if config.get('local'):
            p = subprocess.run(['memory_pressure'], capture_output=True, text=True, timeout=15)
            (out / 'memory-pressure.txt').write_text(p.stdout + p.stderr)
            # macOS pressure level: 1 normal, 2 warning, 4 critical. Fail closed.
            level = subprocess.check_output(['sysctl', '-n', 'kern.memorystatus_vm_pressure_level'], text=True).strip()
            if p.returncode or level != '1':
                raise RuntimeError('local memory pressure is not confirmed normal: ' + level)
        rows = manifest(Path(config['root']))
        encoded = json.dumps(rows, separators=(',', ':')).encode()
        (out / 'input-manifest.json').write_bytes(encoded + b'\n')
        record['inputSha256'] = hashlib.sha256(encoded).hexdigest()
        record['runtime'] = {}
        for tool in ('python3', 'bun', 'node', 'git'):
            try:
                r = subprocess.run([tool, '--version'], capture_output=True, text=True, timeout=10)
                record['runtime'][tool] = r.stdout.strip() if r.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired):
                record['runtime'][tool] = None
        save()
        rc = 0
        if config['install']:
            record['phase'] = 'install'; save()
            rc = execute(['bash', '-o', 'pipefail', '-c', config['install']], 'install.log')
        if rc == 0:
            # Dependencies are baseline input, never copied just because install created them.
            baseline = evidence.inventory(Path(config['root']))
            evidence.atomic_json(out / 'command-baseline.json', baseline)
            record['phase'] = 'command'; save()
            rc = execute(config['command'], 'command.log')
        record.update(status='passed' if rc == 0 else 'failed', exitCode=rc)
    except JobTimeout:
        record.update(status='timeout', timeout=True, exitCode=124)
        print(f'offload: timeout after {timeout}s of slot ownership; command killed', file=sys.stderr)
    except (Exception, KeyboardInterrupt) as e:
        record.update(status='interrupted' if isinstance(e, (InterruptedError, KeyboardInterrupt)) else 'error', error=str(e), exitCode=1)
        print('offload:', e, file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        kill_groups()
        if active is not None:
            try: active.wait(timeout=5)
            except subprocess.TimeoutExpired:
                record['containmentError'] = 'direct command did not terminate within bounded wait; work retained'
        # Keep the pool/barrier through evidence I/O: an exclusive benchmark
        # must not overlap the previous run's hashing/copying.
        deadline = held_since + timeout
        try:
            quiescent = boundary.quiesce()
        except (OSError, ValueError, RuntimeError) as error:
            quiescent = False
            record['containmentError'] = str(error)
        record['processBoundary'] = dict(available=boundary.available, quiescent=quiescent, detail=boundary.detail)
        # Installed dependencies are hardlinks or copies, so removing the store
        # never breaks retained work.
        shutil.rmtree(install_cache, ignore_errors=True)
        record['installCache'] = dict(isolated=True, removed=not install_cache.exists())
        record['cleanupEligible'] = False
        try:
            if record.get('containmentError') or (sys.platform.startswith('linux') and not quiescent):
                record['captureError'] = 'kernel descendant quiescence not proven; work retained'
            elif baseline is None:
                record['captureError'] = 'command baseline unavailable; work retained'
            else:
                record['artifacts'] = evidence.capture(Path(config['root']), out, baseline, deadline)
                record['cleanupEligible'] = quiescent
        except (OSError, ValueError, RuntimeError) as error:
            record['captureError'] = str(error)
            if isinstance(error, evidence.EvidenceDeadline):
                record.update(status='timeout', timeout=True, exitCode=124)
        record['evidenceProtocol'] = evidence.PROTOCOL
        record['finished'] = time.time()
        record['heldSeconds'] = time.monotonic() - held_since
        save()
        try:
            evidence.seal(out, request, record, deadline)
        except (OSError, ValueError, RuntimeError) as error:
            record['evidenceError'] = str(error); record['cleanupEligible'] = False
            if isinstance(error, evidence.EvidenceDeadline):
                record.update(status='timeout', timeout=True, exitCode=124)
            save()
        owner_file.unlink(missing_ok=True)
        for handle in reversed(locks):
            fcntl.flock(handle, fcntl.LOCK_UN); handle.close()
        run_guard.close()
    if record.get('evidenceError') or record.get('captureError') or record.get('containmentError'):
        return 124 if record['status'] == 'timeout' else 1
    return 124 if record['status'] == 'timeout' else (0 if record['exitCode'] == 0 else 1)


if __name__ == '__main__':
    sys.exit(run(json.loads(Path(sys.argv[1]).read_text())))
