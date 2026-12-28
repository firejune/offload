# Offload

Offload sends a snapshot of your working tree over SSH, runs a command in an
isolated work directory, and brings back verified logs and artifacts. Jobs
share a bounded worker pool. Offload starts the runner on demand.

## Install

Clone or unpack the whole checkout and put its `scripts` directory on your
`PATH`. The `offload` executable uses the adjacent Python scripts.

```sh
git clone https://github.com/firejune/offload.git
export PATH="$PWD/offload/scripts:$PATH"
offload --help
```

Submit from macOS or Linux with Bash, Python 3.9 or newer, Git, OpenSSH, and
rsync. The worker needs Bash, Python 3.9 or newer, rsync, and the tools your
command uses. Configure noninteractive SSH authentication and verify the
worker's host key before submitting. Set the host variables to plain SSH
aliases and put the user, port, and identity settings in your SSH config.

| Pool | Select with | Host variable | Default SSH alias | Slots |
| --- | --- | --- | --- | ---: |
| Primary Windows SSH into WSL | Default | `OFFLOAD_HOST` | `offload-primary` | 6 |
| Direct SSH to Linux or macOS | `--ssh` | `OFFLOAD_SSH_HOST` | `offload-ssh` | 2 |
| Secondary Windows SSH into WSL | `--secondary` | `OFFLOAD_SECONDARY_HOST` | `offload-secondary` | 4 |

For WSL pools, the Windows SSH account must be able to invoke `wsl.exe` and
run Bash, Python, and rsync in its default distribution. The free-space guard
checks the Windows C: volume at `/mnt/c`. The direct SSH pool checks the
worker's home volume. Use a remote home path made of ASCII letters, digits,
slashes, dots, underscores, and hyphens. Linux workers need process subreaper
support and a mounted `/proc`. A macOS SSH worker uses `ps` and `lsof` to check
that the job's process groups and work tree are no longer in use. Local mode
uses the macOS `memory_pressure` and `sysctl` tools.

## Run a job

Run from the directory you intend to send. Supply a job label, an owner, and
a session identifier that you can use to find your job in the pool.

```sh
offload --label "test suite" --owner dev --session demo-01 -- python3 -m unittest
offload --ssh --label "smoke test" --owner dev --session demo-02 -- ./smoke.sh
offload --status
offload --status --ssh
offload --status --secondary
offload --status --local
```

Use `--exclusive` for timing-sensitive jobs on the primary or local pool. The
slot time limit is 60 minutes for ordinary jobs and 15 minutes for exclusive
jobs. It includes dependency installation, execution, and evidence capture.
Queue wait is outside that limit. Exclusive mode applies only to jobs using
the same Offload lock. Other schedulers and workloads can still use the machine.

Offload detects Bun, pnpm, npm, and Yarn lockfiles in the submitted directory
and selects the corresponding install command. Pass `--install ''` to skip
installation, `--install 'command'` to supply your own, or `--script FILE`
to upload a shell script for a long command. Use `--local` explicitly to run in
the live working tree on macOS. Changes made by the job then affect that tree.

To pause new submissions, create `~/.config/offload/paused`. Offload uses
`$XDG_CONFIG_HOME/offload/paused` when that variable is set. Set
`OFFLOAD_PAUSE_FILE` to override the path. An empty file pauses all submissions.
A file with one repository name per line pauses those repositories and their
worktrees. Status and pruning remain available. An operator can bypass the
pause for a submission with `OFFLOAD_RESUME_OVERRIDE=1`.

## Snapshot and trust boundary

A Git snapshot includes tracked files present in the working tree and
untracked files Git does not ignore. It uses the current file contents,
including uncommitted changes. Submodules arrive as empty directories.
Outside Git, rsync reads per-directory `.gitignore` files using its own filter
syntax. Both omit `.git`, `node_modules`, and the top-level `.claude/worktrees`
directory. Add exclusions using whitespace-separated rsync patterns in
`OFFLOAD_EXCLUDE`. Keep the source unchanged while Offload stages it.
Commands that need Git history or submodule contents need their own input
preparation.

On supported APFS volumes, staging Git files can use copy-on-write clones to
reduce local copying. Offload copies bytes when cloning is unsupported or would
cross volumes. The remote transfer still uses rsync. `OFFLOAD_BASE=1` on WSL
pools reuses a remote upload base and prepares a private working copy for each
job. For path-only checks, `OFFLOAD_STUB='assets/*.png'` makes matching,
recognized media files empty in the snapshot. Keep it off for jobs that need
the original contents.

Use a trusted worker and source tree. Commands and install scripts run with
access to the SSH account's files and services. The worker receives every
included file, even untracked files. Keep secrets outside the snapshot and
out of command arguments and logs. Protect the worker account and the local
evidence directory, which can contain source paths, job identity, logs, and
generated files.

## Evidence and retention

Offload prints the local evidence path. Start with `result.json` and
`command.log`. For remote jobs, `receipt.json` records successful verification
of the recovered evidence. If the connection drops, check the receipt and
pool status before submitting again. Pending evidence downloads can be retried
without rerunning the job. Offload removes the remote work tree only after
verification and when the runner can establish that it is safe to remove.
Use `OFFLOAD_KEEP_WORK=1` to retain it for inspection.

Local evidence defaults to `~/.local/state/offload` (`OFFLOAD_HOME`). Use
`--keep` when submitting or add a `.keep` file to pin a local run. Offload prunes
completed runs by age and storage usage and first appends a receipt to
`pruned.jsonl`. The default age limit is 3 days (`OFFLOAD_KEEP_DAYS`). The
local size limit is 20 GiB (`OFFLOAD_KEEP_GB`). Remote runs live under
`~/offload/runs`. The primary, direct SSH, and secondary pools default to
150, 1, and 20 GiB respectively. Set `OFFLOAD_REMOTE_KEEP_GB`,
`OFFLOAD_SSH_REMOTE_KEEP_GB`, or `OFFLOAD_SECONDARY_REMOTE_KEEP_GB` to adjust
the corresponding limit.

```sh
offload --prune --dry-run
offload --prune --remote --dry-run
python3 /path/to/offload/scripts/offload-evidence.py retry \
  --home "$HOME/.local/state/offload" --host offload-primary
python3 /path/to/offload/scripts/offload-evidence.py archive \
  --out /path/to/run --destination /path/to/run.tar.gz --apply
```

See the [contribution guide](CONTRIBUTING.md) for reporting bugs, submitting
changes, and running tests.

Offload is available under the [MIT License](LICENSE).
