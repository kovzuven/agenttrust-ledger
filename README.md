# AgentTrust Ledger

**Experimental v0.1.0 — static review aid, not a security certification.**
A small offline Python 3.11+ pre-install review tool for local AI extension files. It inventories files, flags static patterns, compares inferred capabilities and license indicators between reports, and records coverage. It complements existing scanners; it is not a replacement for isolation or manual review.

## Run from source (no extra packages)
From the repository root in PowerShell: `$env:PYTHONPATH = "src"`; in POSIX shell: `export PYTHONPATH=src`.
```text
python -m agenttrust_ledger rules
python -m agenttrust_ledger scan examples/sample-skill --format json --output before.json
python -m agenttrust_ledger verify before.json
python -m agenttrust_ledger diff before.json after.json
python tools/run_tests.py
```
The installed console command is `agenttrust-ledger` (not `agenttrust`). The commands above run directly from source and require no package installation. Use a new report file **outside** the scan target. Exit codes: 0 no policy triggers, 1 blocked/verification failed, 2 input error, 3 incomplete, 4 review required. Diff only accepts complete reports with matching self-digests; `--fail-on-regression` returns 1 on detected expansion.

## Coverage and trust limits
Simple scalar Skill frontmatter only (not full YAML); complex metadata is incomplete. Supports saved JSON and TOML, limited AST and text rules; no live MCP connections. No full license-expression validation, vulnerability database, runtime behavior monitoring, or sandbox. Static detections are heuristic. Unknown formats, exclusions and unsupported binary content are marked incomplete. File/directory checks are best-effort, not secure confinement against concurrent hostile filesystem mutation. Scan a stable local copy as an unprivileged user, never a root drive or live untrusted process directory. Time limits are cooperative inventory limits, not a hard watchdog. SHA-256 is integrity only, not authenticity. Reports may contain sensitive filenames, hashes, hostnames and metadata-derived identifiers; keep local, review before sharing. No raw finding snippets by default. No secret-redaction guarantee. No guarantee that a clean scan means a skill is safe. The default runtime has no third-party dependencies; do not install optional unreviewed extras.

## Validation
The review candidate passed 19 synthetic tests on Linux Python 3.12 and the Windows 11 preflight, including NTFS junction and console-encoding checks. The release changes the command name to `agenttrust-ledger` and updates documentation. The [public CI run](https://github.com/kovzuven/agenttrust-ledger/actions/runs/50758307561) passed all four Windows/Linux and Python 3.11/3.12 jobs, each with 19 tests passing and zero failures. The v0.1.0 release archive was verified against the reviewed 20-file snapshot. Independent comprehensive security review is still outstanding. Do not use this as a sole security gate.

See SECURITY.md and CONTRIBUTING.md. Licensed under Apache-2.0. See LICENSE and NOTICE.
