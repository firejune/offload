#!/usr/bin/env python3
"""Read farm capacity and owner metadata without submitting a job."""
import fcntl
import json
import os
from pathlib import Path
import sys
import time


def busy(path, mode=fcntl.LOCK_EX):
    try:
        handle = open(path, 'r+')
    except FileNotFoundError:
        return False
    with handle:
        try:
            fcntl.flock(handle, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(handle, fcntl.LOCK_UN)
        return False


def status(lock, capacity):
    used = sum(busy(f'{lock}.slot{i}') for i in range(capacity))
    exclusive = busy(lock, fcntl.LOCK_SH)
    admission = busy(lock + '.admission')
    print(f'slots: {used}/{capacity} occupied, {capacity-used} free')
    print(f'exclusive: {"active" if exclusive else "no"}; admission: {"waiting" if admission else "open"}')
    print(f'available now: {0 if exclusive or admission else capacity-used} (snapshot)')
    owners = []
    for path in Path(lock + '.owners').glob('*.json'):
        try:
            item = json.loads(path.read_text())
            os.kill(item['pid'], 0)
            owners.append(item)
        except (OSError, ValueError, KeyError):
            continue
    for item in owners:
        identity = item.get('identity', {})
        who = ' / '.join(identity.get(k, 'legacy unknown') for k in ('project', 'owner', 'label', 'sessionId', 'machine'))
        minutes = max(0, time.time() - item['started']) / 60
        limit = item.get('timeoutSeconds')
        elapsed = f'{minutes:.1f}/{limit / 60:g} min' if isinstance(limit, (int, float)) and limit > 0 else f'{minutes:.1f} min (limit unknown)'
        mode = 'exclusive' if item.get('exclusive') else f"slot {item.get('slot')}"
        print(f"{item['id']}: {who} | {mode} | {elapsed}")
    if (used or exclusive) and not owners:
        print('holder metadata unavailable (legacy runner)')


def disk(path, minimum):
    """Windows C: holds the WSL disk; offload refuses new jobs below the guard."""
    try:
        s = os.statvfs(path)
    except OSError as error:
        print(f'windows C: free: unreadable ({error}); new jobs refused while guard {minimum:g} GiB is on'); return
    free = s.f_bavail * s.f_frsize / 1024 ** 3
    state = 'off' if minimum == 0 else ('open' if free >= minimum else 'REFUSING new jobs')
    print(f'windows C: free: {free:.1f} GiB; admission guard {minimum:g} GiB: {state}')


def home_disk(minimum):
    """Check free space on the POSIX host filesystem that holds the jobs."""
    s = os.statvfs(os.path.expanduser('~'))
    free = s.f_bavail * s.f_frsize / 1024 ** 3
    state = 'off' if minimum == 0 else ('open' if free >= minimum else 'REFUSING new jobs')
    print(f'ssh disk free: {free:.1f} GiB; admission guard {minimum:g} GiB: {state}')


# Slot counts mirror offload-job.py (POOL_SLOTS / LOCAL_POOL_SLOTS / SSH_POOL_SLOTS / SECONDARY_POOL_SLOTS);
# this file is piped to the remote python3, so it cannot import them.
if __name__ == '__main__':
    local = '--local' in sys.argv[1:]
    ssh = '--ssh' in sys.argv[1:]
    if local:
        status(f'/tmp/offload-local-{os.getuid()}.lock', 2)
    elif ssh:
        status('/tmp/offload-ssh.lock', 2)
    elif '--secondary' in sys.argv[1:]:
        status('/tmp/offload-secondary.lock', 4)
    else:
        status('/tmp/offload.lock', 6)
    if not local and '--min-free-gb' in sys.argv[1:-1]:
        minimum = float(sys.argv[sys.argv.index('--min-free-gb') + 1])
        home_disk(minimum) if ssh else disk('/mnt/c', minimum)
