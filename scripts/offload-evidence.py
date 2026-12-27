#!/usr/bin/env python3
"""Verified evidence recovery and explicit archival. No job command is retried."""
import argparse
import calendar
import contextlib
import errno
import fcntl
import fnmatch
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

PROTOCOL = 1
MAX_ARTIFACT_BYTES = 1024 ** 3
MAX_CAPTURE_BYTES = 4 * 1024 ** 3
# '.keep' is the documented local pin (README "Local retention"); it never belongs
# to the sealed tree, so pinning a run before or after recovery cannot fail verify.
INTERNAL = {'.runner.lock', '.recovery.lock', '.recovery.json', 'receipt.json',
            'evidence-manifest.json', 'complete.json', '.keep'}
TERMINAL = {'passed', 'failed', 'error', 'timeout', 'interrupted'}
class EvidenceDeadline(ValueError):
    pass


def check_deadline(deadline):
    if deadline is not None and time.monotonic() >= deadline:
        raise EvidenceDeadline('slot deadline reached during evidence capture; work retained')


SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10']
# The transport is recorded for recovery. Entries without a transport use WSL.
TRANSPORTS = {'wsl': ('wsl.exe -e bash -s', ['--rsync-path=wsl.exe rsync']), 'ssh': ('bash -s', [])}


def transport_of(name):
    if name not in TRANSPORTS:
        raise ValueError('unknown transport ' + repr(name))
    return TRANSPORTS[name]


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp-' + str(os.getpid()))
    with temporary.open('wb') as handle:
        handle.write(encoded(value)); handle.flush(); os.fsync(handle.fileno())
    os.replace(temporary, path)


def read_json(path):
    return json.loads(Path(path).read_text())


def file_hash(path, deadline=None):
    check_deadline(deadline)
    before = os.stat(path, follow_symlinks=False)  # Path.stat(follow_symlinks=) requires Python 3.10
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            check_deadline(deadline)
            h.update(block)
    after = os.stat(path, follow_symlinks=False)
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError('file changed while reading: ' + str(path))
    return h.hexdigest()


def safe_link(root, path, target):
    resolved = (path.parent / target).resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError('symlink escapes evidence/source boundary: ' + str(path))


def inventory(root, excluded=(), deadline=None):
    root = Path(root)
    check_deadline(deadline)
    rows = []
    def unreadable(error):
        raise error
    for base, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        check_deadline(deadline)
        links = [name for name in dirs if Path(base, name).is_symlink()]
        dirs[:] = sorted(set(dirs) - set(links))
        for name in sorted(files + links):
            path = Path(base, name); rel = path.relative_to(root).as_posix()
            if rel in excluded:
                continue
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path); safe_link(root, path, target)
                rows.append(dict(path=rel, kind='link', target=target))
            elif stat.S_ISREG(info.st_mode):
                rows.append(dict(path=rel, kind='file', size=info.st_size,
                                 mode=stat.S_IMODE(info.st_mode), sha256=file_hash(path, deadline)))
            else:
                raise ValueError('unsupported file type: ' + str(path))
    return sorted(rows, key=lambda row: row['path'])


def capture(root, out, baseline, deadline=None):
    """Copy only command-created/changed content, including changed dependencies."""
    root = Path(root); out = Path(out)
    before = {row['path']: row for row in baseline}
    after = inventory(root, deadline=deadline)
    changes = [row for row in after if before.get(row['path']) != row]
    total = sum(row.get('size', 0) for row in changes)
    if total > MAX_CAPTURE_BYTES or any(row.get('size', 0) > MAX_ARTIFACT_BYTES for row in changes):
        raise ValueError('command artifacts exceed capture limit; work retained')
    destination = out / 'artifacts'
    for row in changes:
        check_deadline(deadline)
        source = root / row['path']; target = destination / row['path']
        target.parent.mkdir(parents=True, exist_ok=True)
        if row['kind'] == 'link':
            link = row['target']
            if os.path.isabs(link):
                link = os.path.relpath(link, source.parent)
            target.symlink_to(link)
        else:
            with source.open('rb') as reader, target.open('wb') as writer:
                for block in iter(lambda: reader.read(1024 * 1024), b''):
                    check_deadline(deadline); writer.write(block)
            target.chmod(row['mode'])
            if file_hash(target, deadline) != row['sha256']:
                raise ValueError('artifact changed during capture: ' + row['path'])
    # No command descendants should remain; reject writers that escaped their group.
    if inventory(root, deadline=deadline) != after:
        raise ValueError('work changed during artifact capture')
    report = dict(protocol=PROTOCOL, changed=changes,
                  deleted=sorted(set(before) - {row['path'] for row in after}), bytes=total)
    atomic_json(out / 'artifacts.json', report)
    return dict(files=len(changes), bytes=total, deleted=len(report['deleted']))


def seal(out, request, result, deadline=None):
    out = Path(out)
    atomic_json(out / 'request.json', request)
    manifest = dict(protocol=PROTOCOL, id=request['id'], files=inventory(out, INTERNAL, deadline))
    atomic_json(out / 'evidence-manifest.json', manifest)
    atomic_json(out / 'complete.json', dict(protocol=PROTOCOL, id=request['id'],
        manifestSha256=digest((out / 'evidence-manifest.json').read_bytes()),
        requestSha256=digest(encoded(request)), resultSha256=digest((out / 'result.json').read_bytes())))


def verify(out, run_id, expected_request=None):
    out = Path(out)
    complete = read_json(out / 'complete.json')
    manifest_bytes = (out / 'evidence-manifest.json').read_bytes()
    manifest = json.loads(manifest_bytes)
    if complete.get('protocol') != PROTOCOL or manifest.get('protocol') != PROTOCOL:
        raise ValueError('legacy/unrecognised evidence protocol; retained')
    if complete.get('id') != run_id or manifest.get('id') != run_id:
        raise ValueError('mismatched evidence run ID')
    if digest(manifest_bytes) != complete.get('manifestSha256'):
        raise ValueError('manifest digest mismatch')
    request = read_json(out / 'request.json'); result = read_json(out / 'result.json')
    if request.get('id') != run_id or result.get('id') != run_id:
        raise ValueError('mismatched request/result ID')
    if expected_request is not None and request != expected_request:
        raise ValueError('recovered request does not match submitted request')
    if (digest(encoded(request)) != complete.get('requestSha256') or
            digest((out / 'result.json').read_bytes()) != complete.get('resultSha256')):
        raise ValueError('request/result digest mismatch')
    if (result.get('status') not in TERMINAL or not isinstance(result.get('exitCode'), int)
            or not isinstance(result.get('finished'), (int, float))):
        raise ValueError('no terminal completion result')
    if inventory(out, INTERNAL) != manifest.get('files'):
        raise ValueError('incomplete or changed evidence tree')
    return complete, request, result


@contextlib.contextmanager
def held_lock(path, must_exist=False):
    path = Path(path)
    if path.is_symlink() or (must_exist and not path.is_file()):
        raise ValueError('missing/unsafe run lock; legacy run retained')
    with path.open('a+') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def checked_run(run, run_id):
    run = Path(run)
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', run_id)
            or run.name != run_id or run.parent.name != 'runs' or run.parent.parent.name != 'offload'
            or any(path.is_symlink() for path in (run, run.parent, run.parent.parent)) or not run.is_dir()):
        raise ValueError('unsafe run directory')
    if (run / 'work').is_symlink() or (run / 'evidence').is_symlink():
        raise ValueError('symlink work/evidence directory refused')
    return run


def cleanup_remote(run, run_id, manifest_sha, archive_sha=None):
    run = checked_run(run, run_id); out = run / 'evidence'
    if archive_sha and not out.exists():
        previous = read_json(run / 'archive.json')
        if previous.get('manifestSha256') == manifest_sha and previous.get('archiveSha256') == archive_sha:
            return dict(state='archived', id=run_id)
        raise ValueError('mismatched prior archive receipt')
    with held_lock(out / '.runner.lock', must_exist=True):
        complete, request, result = verify(out, run_id)
        if complete['manifestSha256'] != manifest_sha:
            raise ValueError('receipt does not match current remote evidence')
        if request.get('root') != str(run / 'work') or request.get('out') != str(out) or request.get('local'):
            raise ValueError('request paths do not identify this exact remote work')
        boundary = result.get('processBoundary', {})
        if not result.get('cleanupEligible') or not boundary.get('available') or not boundary.get('quiescent'):
            raise ValueError('process containment or artifact capture incomplete; work retained')
        if archive_sha:
            if (run / 'work').exists():
                raise ValueError('work must be safely recovered/cleaned before evidence archival')
            atomic_json(run / 'archive.json', dict(protocol=PROTOCOL, id=run_id,
                manifestSha256=manifest_sha, archiveSha256=archive_sha, at=time.time()))
            shutil.rmtree(out)
            return dict(state='archived', id=run_id)
        previous = read_json(run / 'cleanup.json') if (run / 'cleanup.json').exists() else {}
        history = previous.get('history', [])
        audit = dict(protocol=PROTOCOL, id=run_id, manifestSha256=manifest_sha, at=time.time(), state='pending', history=history)
        atomic_json(run / 'cleanup.json', audit)
        try:
            if (run / 'work').exists():
                shutil.rmtree(run / 'work')
        except OSError as error:
            audit.update(error=str(error)); history.append(dict(at=time.time(), state='failed', error=str(error)))
            atomic_json(run / 'cleanup.json', audit)
            raise
        audit.update(state='done'); history.append(dict(at=time.time(), state='done'))
        atomic_json(run / 'cleanup.json', audit)
        return audit


def remote_call(host, run, arguments, timeout, transport='wsl'):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', host):
        raise ValueError('use a plain SSH host alias')
    command = shlex.join(['python3', str(Path(run) / 'offload-evidence.py'), *arguments])
    response = subprocess.run([*SSH, host, transport_of(transport)[0]], input=command+'\n',
                              text=True, capture_output=True, timeout=timeout)
    if response.returncode:
        raise RuntimeError('remote cleanup refused/failed: ' + response.stderr.strip())
    return json.loads(response.stdout)


class Lost(RuntimeError):
    """Terminal: a separate remote check confirmed the evidence can never be recovered."""


def probe_remote(run, run_id, lock=None):
    """Read the state of one remote run without changing it."""
    run = Path(run)
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', run_id) or run.name != run_id
            or run.parent.name != 'runs' or run.parent.parent.name != 'offload'
            or run.parent.is_symlink() or run.parent.parent.is_symlink() or not run.parent.is_dir()):
        raise ValueError('unsafe run directory')
    answer = dict(protocol=PROTOCOL, id=run_id)
    if not run.exists() and not run.is_symlink():
        answer.update(exists=False, pruned=None)
        with contextlib.suppress(OSError):
            with open(run.parent / 'pruned.jsonl') as ledger:
                for line in ledger:
                    if run_id in line:
                        with contextlib.suppress(ValueError):
                            row = json.loads(line)
                            if isinstance(row, dict) and row.get('id') == run_id:
                                answer['pruned'] = {k: row.get(k) for k in ('reason', 'prunedAt', 'status')}
        return answer
    if run.is_symlink() or not run.is_dir():
        raise ValueError('unsafe run directory')
    out = run / 'evidence'
    answer.update(exists=True, evidence=out.is_dir() and not out.is_symlink(),
                  sealed=(out / 'complete.json').is_file(), archived=(run / 'archive.json').is_file())
    handle = try_lock(out / '.runner.lock')
    answer['runnerLock'] = 'absent' if handle is None else 'held' if handle is False else 'free'
    if handle: handle.close()
    answer['active'] = run_id in active_ids(lock or REMOTE_LOCK)
    with contextlib.suppress(OSError, ValueError, AttributeError):
        answer['status'] = read_json(out / 'result.json').get('status')
    return answer


def remote_probe(host, run, run_id, lock, timeout, transport='wsl'):
    """Run a read-only remote check separately from evidence transfer."""
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', host):
        raise ValueError('use a plain SSH host alias')
    command = (shlex.join(['python3', '-', 'probe', '--run', str(run), '--id', run_id, '--lock', lock])
               + " <<'OFFLOAD_EVIDENCE_PY'\n" + Path(__file__).read_text() + "\nOFFLOAD_EVIDENCE_PY\n")
    response = subprocess.run([*SSH, host, transport_of(transport)[0]], input=command,
                              text=True, capture_output=True, timeout=timeout)
    if response.returncode:
        raise RuntimeError('remote check failed: ' + response.stderr.strip())
    answer = json.loads(response.stdout)
    if not isinstance(answer, dict) or answer.get('id') != run_id or type(answer.get('exists')) is not bool:
        raise ValueError('unrecognised remote check answer')
    return answer


def lost_reason(answer):
    """Why a probed run can never be recovered, or None while it still might be."""
    if not answer['exists']:
        row = answer.get('pruned')
        if isinstance(row, dict) and type(row.get('prunedAt')) in (int, float):
            when = time.strftime('%Y-%m-%dT%H:%MZ', time.gmtime(row['prunedAt']))
            return f"remote run gone (remote prune: {row.get('reason')}, {when})"
        return 'remote run gone (not in the remote prune ledger)'
    # Unsealed and nobody can still seal it: no runner lock held, not in the pool registry.
    if (not answer.get('sealed') and not answer.get('archived')
            and answer.get('runnerLock') != 'held' and not answer.get('active')):
        return f"remote evidence never sealed (status {answer.get('status') or 'none'})"
    return None


def recover(out, host, run, keep=False, timeout=600, transport=None):
    out = Path(out)
    if out.is_symlink() or not out.is_dir():
        raise ValueError('unsafe local recovery directory')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', host):
        raise ValueError('use a plain SSH host alias')
    run_path = Path(run)
    if (not re.fullmatch(r'/[A-Za-z0-9/._-]+', run)
            or any(part in ('.', '..') for part in run.split('/'))
            or run_path.name != out.name or run_path.parent.name != 'runs'
            or run_path.parent.parent.name != 'offload'):
        raise ValueError('unsafe remote recovery path')
    state_path = out / '.recovery.json'
    with held_lock(out / '.recovery.lock'):
        state = read_json(state_path) if state_path.exists() else dict(protocol=PROTOCOL,
            id=out.name, host=host, remoteRun=run, keepWork=keep, attempts=0, state='pending')
        if transport and transport != 'wsl' and not state_path.exists():
            state['transport'] = transport
        transport = state.get('transport', 'wsl'); rsync_path = transport_of(transport)[1]
        if (state.get('protocol'), state.get('id'), state.get('host'), state.get('remoteRun')) != (PROTOCOL, out.name, host, run):
            raise ValueError('recovery identity mismatch')
        if keep: state['keepWork'] = True
        if state['state'] in ('done', 'retained', 'lost'):
            return state
        state.update(attempts=state['attempts']+1, at=time.time(), state='pending', phase='fetch')
        state.setdefault('history', []).append(dict(at=time.time(), attempt=state['attempts'], phase='fetch', state='started'))
        atomic_json(state_path, state)
        stage = out.parent / ('.incoming-' + out.name)
        identified = None
        try:
            if stage.exists(): shutil.rmtree(stage)
            stage.mkdir()
            expected = read_json(out / 'request.json')
            if (expected.get('id') != out.name or expected.get('root') != str(Path(run)/'work')
                    or expected.get('out') != str(Path(run)/'evidence') or expected.get('local')):
                raise ValueError('pending entry does not identify this exact remote run')
            identified = expected
            response = subprocess.run(['rsync', '-az', '-e', shlex.join(SSH), *rsync_path,
                host+':'+str(Path(run) / 'evidence')+'/', str(stage)+'/'], capture_output=True, text=True, timeout=timeout)
            if response.returncode:
                raise RuntimeError('evidence transfer failed: '+response.stderr.strip())
            complete, request, result = verify(stage, out.name, expected)
            receipt = dict(protocol=PROTOCOL, id=out.name, verifiedAt=time.time(),
                           manifestSha256=complete['manifestSha256'], resultSha256=complete['resultSha256'])
            # Receipt is the commit point; interrupted promotions must be reverified.
            (out / 'receipt.json').unlink(missing_ok=True)
            for source in stage.iterdir():
                target = out / source.name
                if target.is_symlink() or target.is_file(): target.unlink()
                elif target.is_dir(): shutil.rmtree(target)
                if source.is_dir() and not source.is_symlink():
                    shutil.copytree(source, target, symlinks=True)
                else:
                    shutil.copy2(source, target, follow_symlinks=False)
            verify(out, out.name, expected)
            atomic_json(out / 'receipt.json', receipt)
            state.update(manifestSha256=complete['manifestSha256'], phase='cleanup')
            atomic_json(state_path, state)
            if state.get('keepWork') or not result.get('cleanupEligible'):
                state.update(state='retained', reason='keep-work' if state.get('keepWork') else 'artifact capture incomplete')
            else:
                state['cleanup'] = remote_call(host, run, ['cleanup', '--run', run, '--id', out.name,
                    '--manifest-sha', complete['manifestSha256']], timeout, transport)
                state.update(state='done')
            state.pop('error', None)
            state['history'].append(dict(at=time.time(), attempt=state['attempts'], phase=state['phase'], state=state['state']))
            atomic_json(state_path, state)
            return state
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
            state.update(error=str(error))
            verdict = None
            if identified is not None and state['phase'] == 'fetch':
                # Establish the remote state separately from the transfer error.
                # If that check cannot run, the entry stays pending.
                try:
                    lock = identified.get('lock')
                    lock = lock if isinstance(lock, str) and lock.startswith('/') else REMOTE_LOCK
                    answer = remote_probe(host, run, out.name, lock, timeout, transport)
                    verdict = lost_reason(answer)
                except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as probe_error:
                    state['probeError'] = str(probe_error)
            if verdict and verdict.startswith('remote run gone') and (out / 'receipt.json').is_file():
                # An earlier attempt already verified the evidence here; only cleanup was left.
                with contextlib.suppress(OSError, ValueError, KeyError):
                    complete, _, _ = verify(out, out.name, identified)
                    if read_json(out / 'receipt.json').get('manifestSha256') == complete['manifestSha256']:
                        state.update(state='done', remote=answer, cleanup=dict(state='remote already gone'))
                        state.pop('error', None); state.pop('probeError', None)
                        state['history'].append(dict(at=time.time(), attempt=state['attempts'], phase='cleanup', state='done'))
                        atomic_json(state_path, state)
                        return state
            if verdict:
                state.update(state='lost', reason=verdict, remote=answer)
                state.pop('probeError', None)
            state['history'].append(dict(at=time.time(), attempt=state['attempts'], phase=state['phase'],
                                         state='lost' if verdict else 'failed', error=str(error)))
            atomic_json(state_path, state)
            if verdict:
                raise Lost(verdict + '; was: ' + str(error)) from error
            raise
        finally:
            if stage.exists(): shutil.rmtree(stage)


def retry(home, host, limit):
    candidates = []
    for path in Path(home).glob('*/.recovery.json'):
        try:
            state = read_json(path)
            if not isinstance(state, dict): continue
            if state.get('protocol') != PROTOCOL or state.get('host') != host or state.get('state') != 'pending': continue
            if state.get('id') != path.parent.name or path.parent.is_symlink(): continue
            last_attempt = state.get('at')
            # Unknown/invalid timestamps have never established a usable attempt
            # time. Retry them first, with a stable path tie-break; a real failed
            # attempt records its new time so it cannot starve later entries.
            if (type(last_attempt) not in (int, float) or last_attempt < 0
                    or (type(last_attempt) is float and not math.isfinite(last_attempt))):
                last_attempt = 0
            candidates.append((last_attempt, str(path), path, state))
        except (OSError, ValueError) as error:
            print('offload: unreadable pending recovery retained: '+str(error), file=sys.stderr)
    attempted = 0
    for _, _, path, state in sorted(candidates)[:max(0, limit)]:
        attempted += 1
        try:
            # The default transport for a pending entry is WSL.
            extra = {'transport': state['transport']} if state.get('transport') else {}
            recover(path.parent, host, state['remoteRun'], state.get('keepWork', False), timeout=30, **extra)
        except Lost as error:
            print(f'offload: recovery {path.parent.name} lost, not retried again: {error}', file=sys.stderr)
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
            print('offload: pending recovery retained: '+str(error), file=sys.stderr)
    return dict(attempted=attempted)


def archive(out, destination, apply=False, delete_remote=False):
    out = Path(out); destination = Path(destination)
    if out.is_symlink() or not out.is_dir():
        raise ValueError('unsafe local archive source directory')
    with held_lock(out / '.recovery.lock'):
        complete, request, result = verify(out, out.name)
        receipt = read_json(out / 'receipt.json')
        if receipt.get('id') != out.name or receipt.get('manifestSha256') != complete['manifestSha256']:
            raise ValueError('no matching verified receipt')
        if destination.resolve().is_relative_to(out.resolve()):
            raise ValueError('archive destination must be outside the recovered evidence directory')
        state = read_json(out / '.recovery.json')
        if delete_remote and state.get('state') != 'done':
            raise ValueError('remote evidence retained until work cleanup is complete')
        plan = dict(id=out.name, archive=str(destination), deleteRemoteEvidence=delete_remote, dryRun=not apply)
        if not apply: return plan
        if destination.exists(): raise ValueError('archive destination already exists')
        destination.parent.mkdir(parents=True, exist_ok=True)
        names = [row['path'] for row in read_json(out / 'evidence-manifest.json')['files']]
        names += ['evidence-manifest.json', 'complete.json', 'receipt.json', '.recovery.json']
        temporary = destination.with_name(destination.name + '.tmp-' + str(os.getpid()))
        try:
            with tarfile.open(temporary, 'w:gz', dereference=False) as bundle:
                for name in names: bundle.add(out / name, arcname=name, recursive=False)
            with tarfile.open(temporary, 'r:gz') as bundle:
                members = bundle.getmembers()
                if [member.name for member in members] != names: raise ValueError('archive member list mismatch')
                rows = {row['path']: row for row in read_json(out / 'evidence-manifest.json')['files']}
                for member in members:
                    row = rows.get(member.name)
                    if member.issym():
                        if not row or row.get('kind') != 'link' or member.linkname != row['target']:
                            raise ValueError('archive symlink mismatch')
                    elif member.isfile():
                        data = bundle.extractfile(member)
                        h = hashlib.sha256()
                        for block in iter(lambda: data.read(1024*1024), b''): h.update(block)
                        expected = row['sha256'] if row else file_hash(out / member.name)
                        if h.hexdigest() != expected: raise ValueError('archive content mismatch')
                    else: raise ValueError('unsupported archive entry')
            # Consume the gzip trailer too; valid tar members alone do not verify
            # a truncated/corrupt compression stream after tar's end marker.
            with gzip.open(temporary, 'rb') as stream:
                for _ in iter(lambda: stream.read(1024 * 1024), b''): pass
            archive_sha = file_hash(temporary)
            os.replace(temporary, destination)
            audit = dict(plan, dryRun=False, archiveSha256=archive_sha,
                         manifestSha256=complete['manifestSha256'], verifiedAt=time.time())
            atomic_json(destination.with_name(destination.name+'.receipt.json'), audit)
            if delete_remote:
                audit['remoteCleanup'] = remote_call(state['host'], state['remoteRun'], ['prune-evidence',
                    '--run', state['remoteRun'], '--id', out.name, '--manifest-sha', complete['manifestSha256'],
                    '--archive-sha', archive_sha], 60, state.get('transport', 'wsl'))
                atomic_json(destination.with_name(destination.name+'.receipt.json'), audit)
            return audit
        finally:
            temporary.unlink(missing_ok=True)


# Local retention writes a receipt to pruned.jsonl before removing terminal evidence.
# Remote retention reads ~/offload/runs/<id>/evidence/result.json. A dir is never touched
# while its job is in the pool's owner registry (what --status reads) or holds
# its run lock; nothing at all is pruned while an exclusive job holds the barrier.
JOB_DIR = re.compile(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}')
PRUNING = '.pruning-'
KEEP_DAYS = 3.0
KEEP_GB = 20.0
REMOTE_KEEP_GB = 150.0          # pool-wide; the C: free-space guard is the hard floor
REMOTE_LOCK = '/tmp/offload.lock'
REMOTE_GRACE = 3600             # the size cap never takes a run its owner may still be recovering
LOCAL_CAP_FLOOR = 3600          # protect a local receipt that may still be read or pinned
REMOTE_EVERY = 600              # job-end remote prunes run at most this often; --force overrides


def tree_bytes(path):
    total = 0
    for base, dirs, files in os.walk(path, followlinks=False):
        for name in files + [d for d in dirs if Path(base, d).is_symlink()]:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(base, name)).st_size
    return total


def size_key(path):
    """A terminal run only changes by losing work/ or a rewritten record; these mtimes see both."""
    parts = []
    for item in (path, path / 'work', path / 'evidence', path / 'evidence' / 'result.json'):
        try: parts.append(str(item.lstat().st_mtime_ns))
        except OSError: parts.append('-')
    return ':'.join(parts)


def retention_limits(environ=os.environ, gb_key='OFFLOAD_KEEP_GB', gb_default=KEEP_GB):
    def number(key, default, positive):
        raw = environ.get(key) or ''
        if not raw.strip():
            return default
        try:
            value = float(raw)
        except ValueError:
            value = math.nan
        if not math.isfinite(value) or value < 0 or (positive and value == 0):
            raise ValueError(f'{key}={raw!r} is not a {"positive" if positive else "non-negative"} number; nothing pruned')
        return value
    return number('OFFLOAD_KEEP_DAYS', KEEP_DAYS, False), number(gb_key, gb_default, True)


class Retained(Exception):
    """Not an error: the dir became (or was) active between scan and delete."""


def try_lock(path, mode=fcntl.LOCK_EX):
    """Open an existing lock without creating it; None = absent, False = held."""
    try:
        handle = open(path, 'r')
    except FileNotFoundError:
        return None
    try:
        fcntl.flock(handle, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close(); return False
    return handle


def active_ids(lock):
    """Job ids the pool registry (offload-status/describe_wait) shows as alive."""
    ids = set()
    for path in Path(lock + '.owners').glob('*.json'):
        try:
            item = json.loads(path.read_text())
            os.kill(item['pid'], 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            pass                       # alive under another uid: still active
        except (OSError, ValueError, KeyError, TypeError):
            ids.add(path.stem); continue   # unreadable entry: protect by file name
        ids.add(str(item.get('id', path.stem)))
    return ids


def recovery_state(path):
    with contextlib.suppress(OSError, ValueError, AttributeError):
        return read_json(path / '.recovery.json').get('state')
    return None


def prune_candidate(path, now, keep_id, active=None):
    """A terminal, unpinned, unlocked job dir, or a reason it is retained.

    active is None for the local evidence home. For a remote runs directory it is the
    set of registry-live ids and the record lives under evidence/. There a run
    with no terminal record that is not registry-live is abandoned (its runner or
    upload died, e.g. with WSL on 2026-10-28): age-only, never the size cap, and
    still never while its run lock is held."""
    remote = active is not None
    abandoned = False
    if path.is_symlink() or not path.is_dir() or not JOB_DIR.fullmatch(path.name):
        return None, 'not a job directory'
    if path.name == keep_id:
        return None, 'current invocation'
    if remote and path.name in active:
        return None, 'active job'
    if (path / '.keep').exists() or (path / '.keep').is_symlink():
        return None, 'pinned'
    record = path / 'evidence' if remote else path
    try:
        if remote and record.is_symlink():
            return None, 'symlink evidence'
        if remote and not record.exists() and (path / 'archive.json').is_file():
            # Evidence already archived and pruned by `archive --delete-remote-evidence`.
            raw = (path / 'archive.json').read_bytes(); archived = json.loads(raw)
            result = dict(id=archived.get('id'), status='archived', finished=archived.get('at'))
        else:
            raw = (record / 'result.json').read_bytes()
            result = json.loads(raw)
    except (OSError, ValueError, AttributeError):
        if remote:
            raw, result, abandoned = b'', dict(id=path.name), True
        elif recovery_state(path) == 'lost':
            # A lost recovery never gets a result.json; its state file is the record.
            raw, result = b'', dict(id=path.name, status='lost')
        else:
            return None, 'no readable result.json'
    if not isinstance(result, dict) or result.get('id') != path.name:
        return None, 'not terminal'
    allowed = {'archived'} if remote else {'lost'} if not raw else set()
    if result.get('status') not in TERMINAL | allowed:
        if not remote:
            return None, 'not terminal'
        abandoned = True
    recovery = path / '.recovery.json'
    if recovery.exists():
        try:
            state = read_json(recovery).get('state')
        except (OSError, ValueError, AttributeError):
            return None, 'unreadable recovery state'
        if state not in ('done', 'retained', 'lost'):
            return None, 'recovery ' + str(state)
    try:
        started = calendar.timegm(time.strptime(path.name[:16], '%Y%m%dT%H%M%SZ'))
    except ValueError:
        return None, 'unparseable timestamp'
    finished = result.get('finished')
    if not abandoned and type(finished) in (int, float) and math.isfinite(finished):
        started = max(started, finished)
    locks = (record / '.runner.lock', path / '.recovery.lock')
    return dict(path=path, at=started, age=now - started, raw=raw, result=result, locks=locks, abandoned=abandoned), None


def prune(home, keep_id=None, now=None, environ=os.environ, remote=False, dry_run=False,
          lock=REMOTE_LOCK, force=False):
    home = Path(home)
    empty = dict(pruned=0, freed=0, total=0, errors=[], plan=[], kept=[])
    if home.is_symlink() or not home.is_dir():
        return empty
    if remote and (home.name != 'runs' or home.parent.name != 'offload' or home.parent.is_symlink()):
        raise ValueError('remote prune refuses a directory that is not ~/offload/runs')
    days, gb = (retention_limits(environ, 'OFFLOAD_REMOTE_KEEP_GB', REMOTE_KEEP_GB) if remote
                else retention_limits(environ))
    now = time.time() if now is None else now
    errors = []
    with contextlib.ExitStack() as stack:
        if remote:
            barrier = try_lock(lock, fcntl.LOCK_SH)
            if barrier is False:
                return dict(empty, deferred='exclusive job holds the pool barrier')
            if barrier: stack.callback(barrier.close)
            stamp = home / '.prune.stamp'
            with contextlib.suppress(OSError):
                ago = now - stamp.stat().st_mtime
                if not (force or dry_run) and 0 <= ago < REMOTE_EVERY:
                    return dict(empty, deferred=f'last remote prune {ago / 60:.0f} min ago')
        if not dry_run:
            guard = stack.enter_context(open(home / '.prune.lock', 'a+'))
            try:
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('another prune is running; skipped')
            # A rename that was receipted but not fully removed is finished first.
            for path in sorted(home.iterdir()):
                if path.name.startswith(PRUNING) and JOB_DIR.fullmatch(path.name[len(PRUNING):]) and not path.is_symlink():
                    try: shutil.rmtree(path)
                    except OSError as error: errors.append(f'{path.name}: {error}')
        active = active_ids(lock) if remote else None
        # Re-walking every terminal run at each job end costs
        # minutes, so their sizes are cached by size_key (sizes only rank the cap and fill receipts).
        cache, sizes = {}, {}
        if remote:
            with contextlib.suppress(OSError, ValueError):
                cache = read_json(home / '.sizes.json')
            cache = cache if isinstance(cache, dict) else {}
        candidates, kept, total = [], [], 0
        for path in sorted(home.iterdir()):
            candidate, why = prune_candidate(path, now, keep_id, active)
            size, key = None, None
            if candidate and remote and not candidate['abandoned']:
                key = size_key(path); hit = cache.get(path.name)
                if isinstance(hit, list) and len(hit) == 2 and hit[0] == key and type(hit[1]) is int:
                    size = hit[1]
            if size is None:
                size = 0
                with contextlib.suppress(OSError):
                    size = tree_bytes(path) if path.is_dir() and not path.is_symlink() else path.lstat().st_size
            if key: sizes[path.name] = [key, size]
            total += size
            if candidate:
                candidate['bytes'] = size; candidates.append(candidate)
            elif why != 'not a job directory':
                kept.append((path.name, why, size))
        cap = gb * 1024 ** 3
        chosen = [c for c in candidates if c['age'] > days * 86400]
        for c in chosen:
            if c['abandoned']: c['reason'] = 'abandoned'
        remaining = total - sum(c['bytes'] for c in chosen)
        picked = {id(c) for c in chosen}
        for candidate in sorted((c for c in candidates if id(c) not in picked), key=lambda c: (c['at'], c['path'].name)):
            if remaining <= cap:
                break
            if remote and (candidate['abandoned'] or candidate['age'] <= REMOTE_GRACE):
                continue
            if not remote and candidate['age'] <= LOCAL_CAP_FLOOR:
                continue
            candidate['reason'] = 'cap'; chosen.append(candidate); remaining -= candidate['bytes']; picked.add(id(candidate))
        for candidate in candidates:
            if id(candidate) not in picked:
                kept.append((candidate['path'].name, 'not terminal (within window)' if candidate['abandoned']
                             else 'within window', candidate['bytes']))
        pruned = freed = 0
        plan = []
        for candidate in sorted(chosen, key=lambda c: (c['at'], c['path'].name)):
            path = candidate['path']
            locks = []
            try:
                for lock_path in candidate['locks']:
                    handle = try_lock(lock_path)
                    if handle is False:
                        raise Retained('lock held')
                    if handle: locks.append(handle)
                if dry_run:
                    plan.append((path.name, candidate.get('reason', 'age'), candidate['age'], candidate['bytes']))
                    continue
                # Re-read under the locks: the record must still be the one measured.
                again, why = prune_candidate(path, now, keep_id, active_ids(lock) if remote else None)
                if not again or again['raw'] != candidate['raw']:
                    raise Retained('changed before prune: ' + str(why or 'result.json rewritten'))
                result = candidate['result']; identity = result.get('identity')
                identity = identity if isinstance(identity, dict) else {}
                line = dict(id=path.name, prunedAt=now, reason=candidate.get('reason', 'age'),
                            bytes=candidate['bytes'], status=result.get('status'), exitCode=result.get('exitCode'),
                            resultSha256=digest(candidate['raw']),
                            **{key: identity.get(key) for key in ('label', 'owner', 'sessionId', 'project', 'machine')})
                record = path / 'evidence' if remote else path
                for name, key in (('complete.json', 'manifestSha256'), ('receipt.json', 'manifestSha256'),
                                  ('archive.json', 'manifestSha256')):
                    with contextlib.suppress(OSError, ValueError, AttributeError):
                        source = path / name if name == 'archive.json' else record / name
                        if not line.get('manifestSha256'): line['manifestSha256'] = read_json(source).get(key)
                with open(home / 'pruned.jsonl', 'a') as ledger:
                    ledger.write(json.dumps(line, sort_keys=True) + '\n'); ledger.flush(); os.fsync(ledger.fileno())
                # Receipt first, then an atomic rename, so a partial delete never
                # leaves a job dir that has lost its result.json.
                staged = home / (PRUNING + path.name)
                os.rename(path, staged)
                pruned += 1; freed += candidate['bytes']
                shutil.rmtree(staged)
            except Retained as why:
                kept.append((path.name, str(why), candidate['bytes']))
                continue
            except (OSError, ValueError, RuntimeError) as error:
                errors.append(f'{path.name}: {error}')
            finally:
                for handle in locks: handle.close()
        if remote and not dry_run:
            with contextlib.suppress(OSError):
                for name in list(sizes):
                    if not (home / name).exists(): del sizes[name]
                atomic_json(home / '.sizes.json', sizes)
                (home / '.prune.stamp').touch()
    return dict(pruned=pruned, freed=freed, total=total - freed, errors=errors, plan=plan, kept=kept)


def prune_main(home, keep_id=None, remote=False, dry_run=False, lock=REMOTE_LOCK, force=False, environ=os.environ):
    name = 'offload remote prune' if remote else 'offload prune'
    if dry_run: name += ' (dry run)'
    where = (os.uname().nodename + ':' if remote else '') + str(home)
    try:
        answer = prune(home, keep_id, environ=environ, remote=remote, dry_run=dry_run, lock=lock, force=force)
    except (OSError, ValueError, RuntimeError) as error:
        print(f'{name}: {error}', file=sys.stderr); return 1
    if answer.get('deferred'):
        print(f"{name}: deferred — {answer['deferred']}", file=sys.stderr); return 0
    for error in answer['errors']:
        print(f'{name}: retained ' + error, file=sys.stderr)
    gib = lambda n: f'{n / 1024 ** 3:.2f} GiB'
    if dry_run:
        for job, reason, age, size in answer['plan']:
            print(f'{name}: would prune {job} ({reason}, {age / 86400:.1f} d old, {gib(size)})', file=sys.stderr)
        counts = {}
        for job, why, size in answer['kept']:
            counts[why] = counts.get(why, 0) + 1
            if why != 'within window':
                print(f'{name}: keep {job} ({why}, {gib(size)})', file=sys.stderr)
        going = sum(size for *_, size in answer['plan'])
        print(f"{name}: {len(answer['plan'])} dirs would go ({gib(going)}); kept "
              + (', '.join(f'{n} {why}' for why, n in sorted(counts.items())) or 'none')
              + f"; {gib(answer['total'])} now in {where}", file=sys.stderr)
        return 1 if answer['errors'] else 0
    print(f"{name}: {answer['pruned']} dirs pruned, {gib(answer['freed'])} freed, "
          f"{gib(answer['total'])} now in {where}" + (f", {len(answer['errors'])} errors" if answer['errors'] else ''), file=sys.stderr)
    return 1 if answer['errors'] else 0


def source_tree(tree, repo, uploaded=True, commit=''):
    """Git tree hash of the files a job receives, and whether it differs from HEAD's.

    `uploaded` (remote): every file in the frozen snapshot, ignored or not, because
    each one was sent. Otherwise (local): the files `git status` sees in the live
    tree, i.e. tracked plus unignored. Blobs go to a throwaway object directory
    borrowing the repository's objects, so the repository is never written.
    The comparison is with `commit` (the sourceCommit read before the snapshot), so a
    HEAD that moves meanwhile cannot make the two fields disagree; no commit = dirty.
    Returns dict(sourceTree, sourceDirty); both None when it cannot be computed.
    """
    unknown = dict(sourceTree=None, sourceDirty=None)
    def git(*argv, env=None, cwd=repo):
        return subprocess.run(['git', '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', *argv],
                              cwd=cwd, env=env, capture_output=True, text=True, timeout=600)
    try:
        found = git('rev-parse', '--absolute-git-dir', '--git-path', 'objects')
        if found.returncode != 0:
            return unknown
        git_dir, objects = found.stdout.splitlines()[:2]
        objects = os.path.join(repo, objects) if not os.path.isabs(objects) else objects
        with contextlib.ExitStack() as stack:
            scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='offload-source.')))
            (scratch / 'objects' / 'info').mkdir(parents=True)
            (scratch / 'objects' / 'info' / 'alternates').write_text(os.path.realpath(objects) + '\n')
            env = dict(os.environ, GIT_DIR=git_dir, GIT_WORK_TREE=str(tree), GIT_INDEX_FILE=str(scratch / 'index'),
                       GIT_OBJECT_DIRECTORY=str(scratch / 'objects'))
            for key in ('GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_NAMESPACE'):
                env.pop(key, None)
            added = git('add', '--all', *(['--force'] if uploaded else []), '--', '.', env=env, cwd=tree)
            written = git('write-tree', env=env, cwd=tree) if added.returncode == 0 else added
            if written.returncode != 0:
                return unknown
            value = written.stdout.strip()
        head = git('rev-parse', '--verify', '--quiet', commit + '^{tree}') if commit else None
        # No HEAD to compare means the upload is not any commit: dirty, not unknown.
        return dict(sourceTree=value, sourceDirty=head is None or head.returncode != 0 or head.stdout.strip() != value)
    except (OSError, ValueError, subprocess.SubprocessError):
        return unknown


def describe_source(record):
    """One summary line. A bare HEAD is printed only when the record proves the
    upload was HEAD's tree; a record without the flag (older runners) cannot."""
    commit = record.get('sourceCommit') or None
    tree = record.get('sourceTree') or None
    dirty = record.get('sourceDirty')
    if dirty is False and commit and tree:
        return f'source {commit} (clean; tree {tree})'
    if dirty is True and tree:
        base = f'HEAD {commit} + uncommitted changes' if commit else 'no commit'
        return f'source tree {tree} ({base}; sourceDirty)'
    return 'source unverified' + (f' (HEAD was {commit}; uploaded tree not recorded)' if commit else '')


def literal_snapshot_excludes(excludes):
    """Ordinary basename and rooted path rules. rsync handles other patterns."""
    rules = []
    for pattern in map(os.fsencode, excludes):
        rooted, dirs_only = pattern.startswith(b'/'), pattern.endswith(b'/')
        name = pattern.removeprefix(b'/').removesuffix(b'/')
        parts = name.split(b'/')
        if (not rooted and len(parts) > 1
                or any(part in (b'.', b'..') or not re.fullmatch(rb'[A-Za-z0-9._-]+', part) for part in parts)):
            return None
        rules.append((rooted, name, dirs_only))
    return rules


def snapshot_entries(root):
    listing = subprocess.check_output(
        ['git', '-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'])
    directories = {b'': True}

    def kind(path):
        try:
            return stat.S_IFMT(os.lstat(os.path.join(root, path)).st_mode)
        except (FileNotFoundError, NotADirectoryError):
            return None

    def directory(path):
        if path not in directories:
            directories[path] = directory(path.rpartition(b'/')[0]) and kind(path) == stat.S_IFDIR
        return directories[path]

    entries = {}
    for listed in listing.split(b'\0'):
        if not listed or listed in entries:
            continue
        path = listed.rstrip(b'/')
        if any(part in (b'', b'.', b'..') for part in path.split(b'/')):
            raise ValueError(f'invalid Git snapshot path: {listed!r}')
        # A tracked directory can have been replaced by a symlink in the live
        # tree. Its tracked descendants are absent; never copy through the link.
        if directory(path.rpartition(b'/')[0]):
            file_type = kind(path)
            if file_type is not None and (not listed.endswith(b'/') or file_type == stat.S_IFDIR):
                entries[listed] = file_type
    return entries


def snapshot_clone_function():
    if sys.platform == 'darwin':
        import ctypes
        clone = getattr(ctypes.CDLL(None, use_errno=True), 'fclonefileat', None)
        if clone:
            clone.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
            clone.restype = ctypes.c_int

            def try_clone(source, target_dir, name):
                if clone(source, target_dir, name, 0) == 0:
                    return True
                error = ctypes.get_errno()
                if error not in {errno.EXDEV, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}:
                    raise OSError(error, os.strerror(error), name)
                return False

            return try_clone
    return None


@contextlib.contextmanager
def snapshot_directory(path, *, dir_fd=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open(path if dir_fd is None else b'.', flags, dir_fd=dir_fd)
    try:
        if dir_fd is not None and path:
            for part in path.split(b'/'):
                child = os.open(part, flags, dir_fd=current)
                os.close(current)
                current = child
        yield current
    finally:
        os.close(current)


def snapshot_file(source_dir, target_dir, name, file_type, try_clone, groups):
    info = os.stat(name, dir_fd=source_dir, follow_symlinks=False)
    if stat.S_IFMT(info.st_mode) != file_type:
        raise ValueError(f'file type changed during Git snapshot: {name!r}')
    if file_type == stat.S_IFLNK:
        os.symlink(os.readlink(name, dir_fd=source_dir), name, dir_fd=target_dir)
        if os.utime in os.supports_follow_symlinks:
            os.utime(name, ns=(info.st_atime_ns, info.st_mtime_ns), dir_fd=target_dir, follow_symlinks=False)
        return

    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_dir), 'rb') as source:
        current = os.fstat(source.fileno())
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError(f'file replaced during Git snapshot: {name!r}')
        # rsync -a does not copy BSD file flags. In particular, immutable
        # source flags must not make a cloned file impossible to clean up.
        cloned = try_clone and not getattr(info, 'st_flags', 0) and try_clone(source.fileno(), target_dir, name)
        if not cloned:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(os.open(name, flags, 0o600, dir_fd=target_dir), 'wb') as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
        after = os.fstat(source.fileno())
        if (current.st_size, current.st_mtime_ns, current.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError(f'file changed during Git snapshot: {name!r}')

    # Copy ownership under the same privileges as rsync -a. Apply mode after
    # chown; clonefile itself can also clear the set-ID bits.
    owner = info.st_uid if os.geteuid() == 0 else -1
    group = info.st_gid if os.geteuid() == 0 or info.st_gid in groups else -1
    if owner != -1 or group != -1:
        target_info = os.stat(name, dir_fd=target_dir, follow_symlinks=False)
        if owner not in (-1, target_info.st_uid) or group not in (-1, target_info.st_gid):
            os.chown(name, owner, group, dir_fd=target_dir, follow_symlinks=False)
    if not cloned or info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        os.chmod(name, stat.S_IMODE(info.st_mode), dir_fd=target_dir)
    if not cloned:
        os.utime(name, ns=(info.st_atime_ns, info.st_mtime_ns), dir_fd=target_dir)


def snapshot_git(root, tree, excludes):
    root, tree = os.fsencode(os.path.realpath(root)), os.fsencode(tree)
    entries = snapshot_entries(root)
    rules = literal_snapshot_excludes(excludes)
    listing = tree + b'.files'
    directory_type, link_type, regular_type = stat.S_IFDIR, stat.S_IFLNK, stat.S_IFREG

    def rsync_files(paths, destination):
        with open(listing, 'wb') as handle:
            handle.write(b''.join(path + b'\0' for path in paths))
        subprocess.run(['rsync', '-a', '--from0', b'--files-from=' + listing, root + b'/', destination + b'/'],
                       check=True)

    # A trailing slash in Git's untracked embedded-repository entries has
    # special rsync files-from semantics. Keep that and the full filter grammar.
    if rules is None or any(name.endswith(b'/') or mode not in (directory_type, link_type, regular_type)
                            for name, mode in entries.items()):
        stage = tree + b'.stage'
        rsync_files(entries, stage)
        subprocess.run(['rsync', '-a', b'--link-dest=' + stage, *['--exclude=' + pattern for pattern in excludes],
                        stage + b'/', tree + b'/'], check=True)
        remove_base_tree(Path(os.fsdecode(stage)))
        return

    def rejected(path, is_dir):
        name = path.rpartition(b'/')[2]
        return any((path if rooted else name) == pattern and (is_dir or not dirs_only)
                   for rooted, pattern, dirs_only in rules)

    keep_dirs = {b'': True}
    dirs, files = set(), {}

    def keep_directory(path):
        if path not in keep_dirs:
            parent = path.rpartition(b'/')[0]
            keep_dirs[path] = keep_directory(parent) and not rejected(path, True)
            if keep_dirs[path]:
                dirs.add(path)
        return keep_dirs[path]

    for path, mode in entries.items():
        parent, _, name = path.rpartition(b'/')
        if mode == directory_type:
            keep_directory(path)
        elif keep_directory(parent) and not rejected(path, False):
            files.setdefault(parent, []).append((name, mode))

    # Build the final snapshot directory skeleton with the installed rsync:
    # implied directory metadata varies by implementation. Files-from names
    # without trailing slashes never pull in directory contents.
    rsync_files(sorted(dirs), tree)
    try_clone = snapshot_clone_function()
    groups = set(os.getgroups()) | {os.getegid()}
    with snapshot_directory(root) as source_root, snapshot_directory(tree) as target_root:
        for path, children in files.items():
            with snapshot_directory(path, dir_fd=source_root) as source_dir, snapshot_directory(path, dir_fd=target_root) as target_dir:
                info = os.fstat(target_dir)
                mode = stat.S_IMODE(info.st_mode)
                if mode & 0o300 != 0o300:
                    os.fchmod(target_dir, mode | 0o300)
                try:
                    for name, file_type in children:
                        snapshot_file(source_dir, target_dir, name, file_type, try_clone, groups)
                finally:
                    if mode & 0o300 != 0o300:
                        os.fchmod(target_dir, mode)
                    os.utime(target_dir, ns=(info.st_atime_ns, info.st_mtime_ns))


# Only recognized media can become a placeholder. The optional extension list
# narrows this set; a text file with a media suffix still needs a media signature.
MEDIA_MAGIC = {
    'png': (b'\x89PNG\r\n\x1a\n',), 'jpg': (b'\xff\xd8\xff',),
    'gif': (b'GIF87a', b'GIF89a'), 'bmp': (b'BM',),
    'tif': (b'II*\0', b'MM\0*', b'II+\0', b'MM\0+'),
    'psd': (b'8BPS\0\x01', b'8BPS\0\x02'), 'ico': (b'\0\0\x01\0',),
    'webm': (b'\x1a\x45\xdf\xa3',), 'ogg': (b'OggS\0',),
    'flac': (b'fLaC',),
}
for _alias, _canonical in (('jpeg', 'jpg'), ('tiff', 'tif'), ('mkv', 'webm'),
                           ('oga', 'ogg'), ('opus', 'ogg')):
    MEDIA_MAGIC[_alias] = MEDIA_MAGIC[_canonical]
RIFF_MEDIA = {'webp': b'WEBP', 'wav': b'WAVE', 'avi': b'AVI '}
ISO_MEDIA = {'avif', 'mp4', 'mov', 'm4v', 'm4a'}
STUB_EXTENSIONS = sorted(set(MEDIA_MAGIC) | set(RIFF_MEDIA) | ISO_MEDIA | {'mp3', 'aac'})


def media_signature(ext, header):
    if ext in RIFF_MEDIA:
        return header.startswith(b'RIFF') and header[8:12] == RIFF_MEDIA[ext]
    if ext in ISO_MEDIA:
        return (len(header) >= 16 and header[4:8] == b'ftyp'
                and (ext != 'avif' or header[8:12] in (b'avif', b'avis')))
    if ext == 'bmp':
        return len(header) >= 14 and header[6:10] == b'\0' * 4 and header.startswith(b'BM')
    if ext == 'flac':
        return header.startswith(b'fLaC\0\0\0\x22')
    if ext in ('mp3', 'aac'):
        id3 = (len(header) >= 10 and header.startswith(b'ID3') and header[3] in (2, 3, 4)
               and all(byte < 128 for byte in header[6:10]))
        if len(header) < 7:
            return False
        if ext == 'aac':
            frame = header[0] == 0xff and (header[1] & 0xf6) == 0xf0 and (header[2] & 0x3c) < 0x34
        else:
            frame = (header[0] == 0xff and (header[1] & 0xe6) >= 0xe2
                     and (header[1] & 0x18) != 0x08
                     and (header[2] & 0xf0) not in (0, 0xf0) and (header[2] & 0x0c) != 0x0c)
        return id3 or frame
    return header.startswith(MEDIA_MAGIC[ext])


def stub_match(parts, pattern, rooted, directory_only, literal):
    if not rooted:
        candidates = parts[:-1] if directory_only else (parts if literal else parts[-1:])
        return any(fnmatch.fnmatchcase(part, pattern[0]) for part in candidates)
    positions = {0}
    for component in pattern:
        if component == '**':
            if positions:
                positions = set(range(min(positions), len(parts) + 1))
        else:
            positions = {i + 1 for i in positions if i < len(parts) and
                         fnmatch.fnmatchcase(parts[i], component)}
    if directory_only:
        return any(position < len(parts) for position in positions)
    return bool(positions) if literal else len(parts) in positions


def stub_tree(tree, patterns, extensions):
    patterns = shlex.split(patterns)
    extensions = sorted({ext.lower().lstrip('.') for ext in extensions.split()})
    if not patterns or not extensions or any(not re.fullmatch(r'[a-z0-9]+', ext) for ext in extensions):
        raise ValueError('OFFLOAD_STUB needs a path pattern and valid extensions')
    compiled = []
    for pattern in patterns:
        parts = pattern.strip('/').split('/')
        if any(part in ('', '.', '..') for part in parts):
            raise ValueError(f'invalid OFFLOAD_STUB path pattern: {pattern!r}')
        rooted = pattern.startswith('/') or len(parts) > 1
        literal = not any(char in pattern for char in '*?[')
        compiled.append((parts, rooted, pattern.endswith('/'), literal))
    allowed = set(extensions).intersection(STUB_EXTENSIONS)
    root = Path(tree)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('OFFLOAD_STUB requires a snapshot directory')

    def raise_walk_error(error):
        raise error

    names, total, kept_text, kept_ext, kept_unknown = [], 0, 0, 0, 0
    for base, _, files in os.walk(root, onerror=raise_walk_error):
        parent = Path(base)
        parent_info = None
        try:
            for name in files:
                path = parent / name
                rel = path.relative_to(root)
                if not any(stub_match(rel.parts, *pattern) for pattern in compiled):
                    continue
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                ext = path.suffix[1:].lower()
                if ext not in allowed:
                    kept_ext += 1
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, 'rb') as source:
                    header = source.read(8192)
                if not media_signature(ext, header):
                    # A NUL-free, decodable header is likely text. Either way, keep it.
                    try:
                        header.decode('utf-8')
                        if b'\0' in header:
                            kept_unknown += 1
                        else:
                            kept_text += 1
                    except UnicodeDecodeError:
                        kept_unknown += 1
                    continue
                if parent_info is None:
                    parent_info = parent.stat()
                    parent.chmod(stat.S_IMODE(parent_info.st_mode) | stat.S_IWUSR)
                fd, temp = tempfile.mkstemp(prefix='.offload-stub-', dir=parent)
                try:
                    os.fchmod(fd, stat.S_IMODE(info.st_mode))
                    os.utime(fd, ns=(info.st_atime_ns, info.st_mtime_ns))
                    os.replace(temp, path)
                finally:
                    os.close(fd)
                    if os.path.lexists(temp):
                        os.unlink(temp)
                names.append(os.fsencode(rel))
                total += info.st_size
        finally:
            if parent_info is not None:
                parent.chmod(stat.S_IMODE(parent_info.st_mode))
                os.utime(parent, ns=(parent_info.st_atime_ns, parent_info.st_mtime_ns))
    listing = b'\0'.join(sorted(names))
    return dict(patterns=patterns, extensions=extensions, files=len(names), bytes=total,
                keptText=kept_text, keptOtherExtension=kept_ext, keptUnrecognized=kept_unknown,
                listSha256=hashlib.sha256(listing).hexdigest())


BASE_KEY = re.compile(r'[0-9a-f]{64}')


def base_cache(run):
    return run.parent.parent / 'bases' / 'v2'


def base_repo_lock(cache, key):
    locks = cache / '.locks'
    locks.mkdir(parents=True, exist_ok=True)
    if locks.is_symlink():
        raise ValueError('base locks directory is a symlink')
    return os.fdopen(os.open(locks / key, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'a+')


def base_current(repo):
    try:
        target = os.readlink(repo / 'current')
    except FileNotFoundError:
        return None
    generation = repo / target
    if not JOB_DIR.fullmatch(target) or not generation.is_dir() or generation.is_symlink():
        raise ValueError('invalid current base generation')
    return target


def remove_base_tree(root):
    # rsync preserves directory modes. Restore owner access only on directories that
    # are already private to this deletion, never on files linked to another base.
    def writable(folder):
        folder.chmod(stat.S_IMODE(folder.stat().st_mode) | 0o700)

    writable(root)
    for base, dirs, _ in os.walk(root):
        for name in dirs:
            child = Path(base, name)
            if not child.is_symlink():
                writable(child)
    shutil.rmtree(root)


def base_prune(cache, days):
    """Age out unused repository caches. A receiver holds the same lock for its
    complete basis read, private copy, and publication. Lock files stay put."""
    cache = Path(cache)
    if not cache.is_dir() or cache.is_symlink() or cache.parent.is_symlink():
        return 0
    keep_days, _ = retention_limits({'OFFLOAD_KEEP_DAYS': days})
    now = time.time()
    removed = 0
    for repo in cache.iterdir():
        if not BASE_KEY.fullmatch(repo.name):
            continue
        with base_repo_lock(cache, repo.name) as guard:
            try:
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            if repo.is_symlink() or not repo.is_dir():
                continue
            current = base_current(repo)
            touched = (repo / 'current').lstat().st_mtime if current else repo.stat().st_mtime
            if now - touched > keep_days * 86400:
                remove_base_tree(repo)
                removed += 1
    return removed


def base_receive(key, server_args):
    """Receive one rsync upload with an exclusively held per-repo cache lock.
    Only completed generations can be bases. A job always gets its own inodes."""
    if (not BASE_KEY.fullmatch(key) or len(server_args) < 4 or server_args[0] != '--server'
            or '--sender' in server_args or server_args[-2] != '.'):
        raise ValueError('invalid base rsync invocation')
    run = Path(server_args[-1])
    if (not run.is_absolute() or not JOB_DIR.fullmatch(run.name) or run.parent.name != 'runs'
            or run.parent.parent.name != 'offload' or run.resolve() != run):
        raise ValueError('invalid base rsync destination')
    cache = base_cache(run)
    if cache.is_symlink() or cache.parent.is_symlink():
        raise ValueError('base cache directory is a symlink')
    repo = cache / key
    work = run / 'work'
    pending_work = run / '.base-work'
    generation = repo / run.name
    current_temp = repo / ('.current-' + run.name)
    with (run / 'evidence' / '.runner.lock').open('a+') as run_guard, base_repo_lock(cache, key) as guard:
        fcntl.flock(run_guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(guard, fcntl.LOCK_EX)
        if repo.is_symlink() or os.path.lexists(work) or os.path.lexists(pending_work):
            raise ValueError('invalid repo cache or work destination already exists')
        repo.mkdir(exist_ok=True)
        previous = base_current(repo)
        for child in repo.iterdir():
            if child.name != previous and JOB_DIR.fullmatch(child.name) and child.is_dir() and not child.is_symlink():
                remove_base_tree(child)
            elif child.name.startswith('.current-') and JOB_DIR.fullmatch(child.name[9:]) and child.is_symlink():
                child.unlink()
        generation.mkdir()
        try:
            basis = [f'--link-dest={repo / previous}'] if previous else []
            started = time.monotonic()
            received = subprocess.run(['rsync', *server_args[:-2], *basis, '.', str(generation) + '/'],
                                      pass_fds=(guard.fileno(), run_guard.fileno()))
            if received.returncode:
                return received.returncode
            elapsed = time.monotonic() - started
            shutil.copytree(generation, pending_work, symlinks=True)
            os.rename(pending_work, work)
            os.symlink(run.name, current_temp)
            os.replace(current_temp, repo / 'current')
            atomic_json(run / 'base-upload.json', dict(mode='copy', key=key, previous=previous,
                                                      uploadSeconds=round(elapsed, 3)))
        finally:
            if pending_work.is_dir():
                remove_base_tree(pending_work)
            if base_current(repo) != run.name:
                remove_base_tree(generation)
            if current_temp.is_symlink():
                current_temp.unlink()
        if previous:
            try:
                remove_base_tree(repo / previous)
            except OSError as error:
                print(f'offload: stale base {previous} retained: {error}', file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    p = commands.add_parser('recover'); p.add_argument('--out', required=True); p.add_argument('--host', required=True); p.add_argument('--run', required=True); p.add_argument('--keep-work', action='store_true')
    p.add_argument('--transport', choices=sorted(TRANSPORTS), default='wsl')
    p = commands.add_parser('retry'); p.add_argument('--home', required=True); p.add_argument('--host', required=True); p.add_argument('--limit', type=int, default=2)
    for name in ('cleanup', 'prune-evidence'):
        p = commands.add_parser(name); p.add_argument('--run', required=True); p.add_argument('--id', required=True); p.add_argument('--manifest-sha', required=True)
        if name == 'prune-evidence': p.add_argument('--archive-sha', required=True)
    # Read-only facts about one run, queried by remote_probe.
    p = commands.add_parser('probe'); p.add_argument('--run', required=True); p.add_argument('--id', required=True); p.add_argument('--lock', default=REMOTE_LOCK)
    p = commands.add_parser('prune'); p.add_argument('--home', required=True); p.add_argument('--keep-id'); p.add_argument('--dry-run', action='store_true')
    # The wrapper sends this to the remote host with its retention limits.
    p = commands.add_parser('prune-remote'); p.add_argument('--runs', required=True); p.add_argument('--keep-id')
    p.add_argument('--days', default=''); p.add_argument('--gb', default=''); p.add_argument('--lock', default=REMOTE_LOCK)
    p.add_argument('--dry-run', action='store_true'); p.add_argument('--force', action='store_true')
    p = commands.add_parser('archive'); p.add_argument('--out', required=True); p.add_argument('--destination', required=True); p.add_argument('--apply', action='store_true'); p.add_argument('--delete-remote-evidence', action='store_true')
    # Run by offload on the submitting machine: the record's source fields, and its summary line.
    p = commands.add_parser('source-tree'); p.add_argument('--tree', required=True); p.add_argument('--repo', required=True); p.add_argument('--live', action='store_true'); p.add_argument('--commit', default='')
    p = commands.add_parser('snapshot-git')
    p.add_argument('--repo', required=True)
    p.add_argument('--tree', required=True)
    p.add_argument('--exclude', action='append', default=[])
    p = commands.add_parser('describe-source'); p.add_argument('--result', required=True)
    p = commands.add_parser('stub')
    p.add_argument('--tree', required=True)
    p.add_argument('--patterns', required=True)
    p.add_argument('--extensions', default=' '.join(STUB_EXTENSIONS))

    p = commands.add_parser('base-receive')
    p.add_argument('--key', required=True)
    p.add_argument('receiver', nargs=argparse.REMAINDER)
    p = commands.add_parser('base-prune')
    p.add_argument('--cache', required=True)
    p.add_argument('--days', default='')
    p.add_argument('--lock', default=REMOTE_LOCK)
    args = parser.parse_args()
    if args.action == 'snapshot-git':
        try:
            snapshot_git(args.repo, args.tree, args.exclude)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print('offload: snapshot: ' + str(error), file=sys.stderr)
            return 1
        return 0
    if args.action == 'stub':
        try:
            print(json.dumps(stub_tree(args.tree, args.patterns, args.extensions)))
        except (OSError, ValueError) as error:
            print('offload: OFFLOAD_STUB: ' + str(error), file=sys.stderr)
            return 1
        return 0
    if args.action in ('base-receive', 'base-prune'):
        try:
            if args.action == 'base-receive':
                if not args.receiver or args.receiver[0] != '--':
                    raise ValueError('missing rsync receiver arguments')
                return base_receive(args.key, args.receiver[1:])
            barrier = try_lock(args.lock, fcntl.LOCK_SH)
            if barrier is False:
                return 0
            with barrier if barrier else contextlib.nullcontext():
                removed = base_prune(args.cache, args.days)
            if removed:
                print(f'offload: pruned {removed} expired repository base caches', file=sys.stderr)
        except (OSError, ValueError) as error:
            print('offload: OFFLOAD_BASE: ' + str(error), file=sys.stderr)
            return 1
        return 0
    if args.action == 'source-tree':
        print(json.dumps(source_tree(args.tree, args.repo, uploaded=not args.live, commit=args.commit))); return 0
    if args.action == 'describe-source':
        try: record = read_json(args.result)
        except (OSError, ValueError): record = {}
        print(describe_source(record if isinstance(record, dict) else {})); return 0
    if args.action == 'prune':
        return prune_main(args.home, args.keep_id, dry_run=args.dry_run)
    if args.action == 'prune-remote':
        return prune_main(args.runs, args.keep_id, remote=True, dry_run=args.dry_run, lock=args.lock, force=args.force,
                          environ=dict(OFFLOAD_KEEP_DAYS=args.days, OFFLOAD_REMOTE_KEEP_GB=args.gb))
    try:
        if args.action == 'recover': answer = recover(args.out, args.host, args.run, args.keep_work, transport=args.transport)
        elif args.action == 'retry': answer = retry(args.home, args.host, min(2, max(0, args.limit)))
        elif args.action == 'probe': answer = probe_remote(args.run, args.id, args.lock)
        elif args.action == 'archive': answer = archive(args.out, args.destination, args.apply, args.delete_remote_evidence)
        else: answer = cleanup_remote(args.run, args.id, args.manifest_sha, getattr(args, 'archive_sha', None))
        print(json.dumps(answer)); return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        print('offload evidence: '+str(error), file=sys.stderr); return 1


if __name__ == '__main__':
    sys.exit(main())
