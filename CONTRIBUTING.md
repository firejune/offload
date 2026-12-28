# Contributing to Offload

## Report a bug

Open a GitHub issue with the Offload version or commit, the submitter and
worker operating systems, and the pool you used (primary WSL, secondary WSL,
direct SSH, or local). Include a small reproduction, the command and settings
that matter, and the expected and actual results. For a job failure, include
its exit status and relevant excerpts from `result.json`, `command.log`, or
`receipt.json` if available.

Use dummy values and sample files. Remove credentials, private hostnames and
paths, owner and session identifiers, and sensitive output before sharing.
Evidence directories can contain source paths, job metadata, and generated
files. Share only the excerpts needed to reproduce the problem.

## Submit a change

Fork the repository, create a topic branch from the current `main`, and open
a pull request from that branch into `main`. Pull requests are required for
all changes to `main`, including changes by administrators. The minimum
required approval count is zero.

Describe the behavior you changed, how to reproduce it, and what you tested.
Update the [README](README.md) when a change affects usage or defaults.
Contributions are made under the [MIT License](LICENSE).

## Run the tests

From the repository root, run this on macOS or Linux with Bash, Python 3.9 or
newer, Git, and rsync available.

```sh
python3 -m unittest discover -s scripts -v
```

The suite uses temporary directories and local SSH and rsync stand-ins for
remote flows. Some tests require Linux subreaper support and `/proc`, a
non-Linux host, or macOS process groups and `lsof`. Report the platform and
any skips in the pull request. If you also smoke-test with a real worker,
record its platform and pool and include a redacted result and receipt.

## Check the job lifecycle

- For snapshot changes, check tracked edits, untracked and ignored files, and
  exclusions. Keep the input tree stable during staging and keep secrets out
  of it. Use a disposable checkout when testing `--local`, which runs in the
  live tree.
- For pool changes, check admission and locking on the affected pool, including
  the exclusive barrier where supported. Use a trusted worker and disposable
  inputs for any live smoke test.
- For recovery and cleanup changes, check the result and verified receipt
  before removing remote work. If a connection drops, check pool status and
  the receipt before resubmitting. Pending evidence can be downloaded again
  without rerunning the job.
