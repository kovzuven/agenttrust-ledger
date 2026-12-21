# Security Policy

## Threat Model & Scope
AgentTrust Ledger statically inspects untrusted third-party AI skills, MCP configurations, and hook files without executing them or invoking network services. High-priority vulnerabilities include:
- Symlink, NTFS junction, reparse-point, or path traversal outside the scan root
- Accidental execution of scanned code or MCP servers
- Silent suppression via in-target ignore files
- Unbounded resource exhaustion (oversized files, nesting depth, timeouts)
- Secret, header, absolute-path, or sensitive URL leakage into reports
- Any outbound network import introduced into core runtime modules

## Reporting
If GitHub Private Vulnerability Reporting is enabled, use it; otherwise email `kovzuven@gmail.com` with subject `[SECURITY] agenttrust-ledger: <summary>`. Do not open public issues for exploitable defects.

## Volunteer Response Targets
Best-effort acknowledgement within 7 days and triage plan within 21 days for verified issues.

