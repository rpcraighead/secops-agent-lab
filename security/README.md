# SecOps local security pilot

This policy uses Gitleaks 8.30.1 with its shipped default rules, Semgrep CE 1.190.0 with reviewed local YAML, and pre-commit 4.7.0. Run on Linux x86-64 with CPython 3.12, Git, curl, sha256sum and tar. Keep the virtual environment outside the checkout. Review the policy before installation. No service login required.

## Set up in a trusted checkout

    export SECURITY_HOME="$HOME/.local/secops-pilot-1"
    bash security/install.sh
    export PATH="$SECURITY_HOME/venv/bin:$PATH"
    pre-commit validate-config
    pre-commit install
    pre-commit run security-staged

Keep that PATH active for commits. The local hook needs the installed tools. It scans changed index blobs even with unstaged changes. A clean index has no staged targets. Use the full command below to audit the tree. Do not install or run hooks from an untrusted branch. Run the tests only from reviewed code.

## Run checks

    python -I security/test_scan.py
    python -I security/scan.py snapshot
    python -I security/scan.py gate --base "$(git rev-parse origin/main)" --head "$(git rev-parse HEAD)"
    python -I security/scan.py full

Run at the Git top level with complete history. Supply full commit IDs. Snapshot reads HEAD or --head. Gate compares both trees and scans all commits reachable from head but absent from base. Full covers locally available refs via Git history, unique reachable blobs and a broader current-tree analysis. Fetch authorized branches and tags first. Full does not discover hidden server refs. Staged is the only mode reading the index. No mode collects untracked files.

Exit 0 permits progress, including advisory warnings. Exit 1 blocks new secret hits or new ERROR patterns in staged/gate. Snapshot and full also flag existing blockers. Exit 2 means tooling, coverage, revision or input failure. Treat any nonzero status as a stop. Run again with complete history and pinned tools. A zero count means no matches under this policy.

- Gitleaks scans patches plus current file contents with original paths and neutral aliases. Inline suppressions and repository ignore lists are not accepted. The built-in allowlist and detector limits still apply. No archive expansion, LFS object downloads, untracked environment files or unreachable objects. Unsupported symlinks and submodules in the target selection stop the run. Historical raw Git blobs are scanned as neutral files. Counts across passes overlap. Do not sum them.
- Semgrep runs one job with metrics and update checks disabled, isolated home, local rules only, no inline suppressions, strict error handling and a scanned-target check. Python, JS/TS and shell extensions are enumerated in scan.py. HTML inline JS and on-event attributes become separate JS inputs. No imported scripts are fetched. No application or target tests are executed. Templates, SQL, PowerShell, Markdown, infrastructure configuration, dependencies and binaries have no semantic coverage. Dynamic code, shebang-only scripts, other languages and cross-file propagation remain blind spots.
- ERROR covers selected input-to-interpreter flows and explicit Python TLS bypasses. WARNING invites manual review. Full and snapshot add process, HTTP timeout, browser storage and shell download review. Code comparisons use rule, path, matched bytes and multiplicity. Secret comparisons use rule, path and matched lines. Fingerprints stay in memory. Renames or changed lines can retrigger review. Identical sinks can miss a change in surrounding data flow. History alerts can also include reintroductions or merge context.
- Output is aggregate counts only. Temporary trees are private. Never attach scanner JSON, match text, environment values or raw logs to a ticket. Reproduce privately by narrowing staged paths in a disposable checkout. For likely credentials stop sharing, notify the owner privately, revoke or rotate under authorization and remove exposure. Never rewrite shared history automatically.

## Rollout and upgrades

The workflow checks PRs into main with the base policy and no candidate code execution, then main pushes, a daily 05:23 UTC full scan and manual full scans on main. Only contents read is requested. No cache, artifact, SARIF publishing or cloud scanner. Checkout and Python setup are pinned to upstream commits. Both run on GitHub runners if the owner enables this workflow. Bootstrap requires review because the first PR base has no policy. Its check will fail closed until the trusted policy is present. Validate the pilot locally, review scanner and workflow changes independently and use a trusted required workflow if policy tamper resistance is needed. Do not make the first check required before bootstrap. A developer can bypass a hook. A PR may propose workflow edits.

The lock targets CPython 3.12 on Linux x86-64. Every wheel has an exact PyPI SHA-256. On upgrade resolve in a clean isolated environment with pip dry-run, only binary wheels and the official index. Check every distribution URL and hash against PyPI, review lock and rule changes, and rerun fixtures plus baseline. Check the Gitleaks release archive and checksum manifest against both pinned GitHub release digests before changing install.sh.

References include [Gitleaks releases](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1), [Semgrep metrics](https://semgrep.dev/docs/metrics), [Semgrep distribution](https://pypi.org/project/semgrep/1.190.0/), [pre-commit](https://pre-commit.com/) and [pre-commit distribution](https://pypi.org/project/pre-commit/4.7.0/).
