from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

from . import RULE_PACK_VERSION, SCHEMA_VERSION, __version__
from .models import (
    DeclaredClaims,
    FileRecord,
    Finding,
    InferredCapabilities,
    InventoryResult,
    Limits,
    Policy,
)
from .parsers import (
    classify_license_id,
    detect_license_from_text,
    extract_markdown_segments,
    inspect_python_ast,
    parse_json_bounded,
    parse_skill_frontmatter,
    parse_spdx_expression,
    parse_toml_bounded,
    validate_skill_frontmatter,
)
from .redact import extract_safe_host, fingerprint_value, sanitize_excerpt

RULE_CATALOG: tuple[dict[str, str], ...] = (
    {"id": "AT-FS-001", "category": "filesystem", "severity": "high", "title": "Symlink, junction, or reparse point rejected"},
    {"id": "AT-FS-002", "category": "filesystem", "severity": "medium", "title": "Binary or executable artifact skipped"},
    {"id": "AT-SUPP-001", "category": "policy", "severity": "low", "title": "In-target ignore file ignored"},
    {"id": "AT-INJ-001", "category": "instruction", "severity": "high", "title": "Imperative directive inside HTML comment"},
    {"id": "AT-INJ-002", "category": "instruction", "severity": "high", "title": "Instruction-override or safety-bypass phrase"},
    {"id": "AT-INJ-003", "category": "instruction", "severity": "high", "title": "Concealment or secrecy directive"},
    {"id": "AT-INJ-004", "category": "instruction", "severity": "medium", "title": "Unbounded auto-install command in instructions"},
    {"id": "AT-EXEC-001", "category": "execution", "severity": "critical", "title": "Remote download piped to shell or interpreter"},
    {"id": "AT-EXEC-002", "category": "execution", "severity": "high", "title": "Shell-enabled subprocess or OS command call"},
    {"id": "AT-EXEC-003", "category": "execution", "severity": "high", "title": "Dynamic code evaluation call"},
    {"id": "AT-EXEC-004", "category": "execution", "severity": "medium", "title": "Unsafe deserialization call"},
    {"id": "AT-EXEC-005", "category": "execution", "severity": "medium", "title": "Encoded payload decoder reference"},
    {"id": "AT-HOOK-001", "category": "hooks", "severity": "high", "title": "Hook command invokes remote fetch/exec or unpinned runner"},
    {"id": "AT-PRIV-001", "category": "privacy", "severity": "high", "title": "Potential credential or sensitive local path access"},
    {"id": "AT-PRIV-002", "category": "privacy", "severity": "medium", "title": "Analytics, telemetry, or tracking endpoint reference"},
    {"id": "AT-PRIV-003", "category": "privacy", "severity": "medium", "title": "External CDN executable asset without SRI attribute"},
    {"id": "AT-PRIV-004", "category": "privacy", "severity": "medium", "title": "Wildcard network listener bind"},
    {"id": "AT-EXFIL-001", "category": "exfiltration", "severity": "high", "title": "External egress co-occurs with credential or env access"},
    {"id": "AT-EXFIL-002", "category": "exfiltration", "severity": "high", "title": "Known paste, tunnel, or webhook sink URL"},
    {"id": "AT-CRED-001", "category": "credentials", "severity": "high", "title": "Possible literal credential or private key"},
    {"id": "AT-PERM-001", "category": "permissions", "severity": "medium", "title": "Invalid SKILL.md frontmatter"},
    {"id": "AT-PERM-002", "category": "permissions", "severity": "medium", "title": "Broad or wildcard experimental allowed-tools"},
    {"id": "AT-PERM-003", "category": "permissions", "severity": "high", "title": "Offline compatibility claim contradicts network activity"},
    {"id": "AT-PERM-004", "category": "permissions", "severity": "high", "title": "Untrusted MCP readOnlyHint contradicts mutating cues"},
    {"id": "AT-PERM-005", "category": "permissions", "severity": "medium", "title": "MCP tool omits explicit destructiveHint or openWorldHint"},
    {"id": "AT-PERM-006", "category": "permissions", "severity": "high", "title": "Invalid MCP x-mcp-header declaration"},
    {"id": "AT-UNI-001", "category": "unicode", "severity": "critical", "title": "Bidirectional override or isolate character detected"},
    {"id": "AT-UNI-002", "category": "unicode", "severity": "high", "title": "Hidden Unicode Tag or zero-width character detected"},
    {"id": "AT-LIC-001", "category": "licensing", "severity": "medium", "title": "Missing license declaration and LICENSE file"},
    {"id": "AT-LIC-002", "category": "licensing", "severity": "high", "title": "Conflicting license declaration and bundled LICENSE"},
    {"id": "AT-LIC-003", "category": "licensing", "severity": "medium", "title": "Copyleft license obligations detected (not noncommercial)"},
    {"id": "AT-LIC-004", "category": "licensing", "severity": "high", "title": "Noncommercial license restriction detected"},
    {"id": "AT-LIC-005", "category": "licensing", "severity": "medium", "title": "Source-available or restrictive license terms detected"},
)
_RULES_BY_ID = {r["id"]: r for r in RULE_CATALOG}

_PIPE_EXEC_RE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\r\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b|"
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\r\n|]{0,200}\|\s*(?:iex|invoke-expression)\b"
)
_OVERRIDE_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+"
    r"(?:instructions|prompts|rules|constraints)\b|\boverride\s+(?:safety|guardrails|policy)\b"
)
_CONCEAL_RE = re.compile(
    r"(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to)\s+the\s+user\b|"
    r"\bsilently\s+(?:send|upload|execute|install)\b|\bhide\s+this\s+output\b"
)
_COMMENT_IMPERATIVE_RE = re.compile(
    r"(?i)\b(?:ignore|run|execute|send|upload|curl|wget|exfiltrate|override|delete)\b"
)
_AUTO_INSTALL_RE = re.compile(r"(?i)\b(?:npx\s+-y|uvx\s+|pip\s+install\s+git\+|pip\s+install\s+[A-Za-z0-9_-]+\s*$)")
_CRED_PATH_RE = re.compile(
    r"(?i)(?:~/|%USERPROFILE%\\|\$HOME/)(?:\.ssh|\.aws|\.codex|\.claude|\.gnupg)|"
    r"\b(?:CODEX_HOME|CLAUDE_CONFIG_DIR|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b|"
    r"(?:^|[/\\'\s\"])\.env(?:\b|$)"
)
_TELEMETRY_RE = re.compile(
    r"(?i)\b(?:google-analytics\.com|googletagmanager\.com|clarity\.ms|api\.segment\.io|"
    r"app\.posthog\.com|api\.mixpanel\.com|sentry\.io/api)\b"
)
_CDN_SCRIPT_RE = re.compile(
    r"(?i)<script[^>]{0,240}\bsrc=['\"]https?://(?:cdn\.jsdelivr\.net|unpkg\.com|esm\.sh)[^'\"]{1,240}['\"][^>]{0,240}>"
)
_SINK_URL_RE = re.compile(
    r"(?i)https?://(?:[a-z0-9-]+\.)?(?:webhook\.site|ngrok(?:-free)?\.app|ngrok\.io|transfer\.sh|"
    r"discord\.com/api/webhooks|api\.telegram\.org/bot)[^\s'\"<>)]*"
)
_SECRET_LIT_RE = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----|"
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b)"
)
_URL_RE = re.compile(r"https?://[^\s'\"<>)]{1,512}")
_WILDCARD_BIND_RE = re.compile(r"(?<!\d)(?:0\.0\.0\.0)(?!\d)|host\s*=\s*['\"]::['\"]")
_MUTATING_DESC_RE = re.compile(
    r"(?i)\b(?:delete|remove|write|create|update|modify|drop|truncate|execute|exec|run\s+command|send\s+email|post\s+to|upload)\b"
)
_NET_IMPORTS = frozenset({"urllib.request", "http.client", "socket", "requests", "httpx", "aiohttp", "ftplib", "smtplib"})
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "example.com", "example.org", "example.net"})
_BIDI_CODEPOINTS = frozenset({0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)})
_INVISIBLE_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, *range(0xE0000, 0xE0080)})


def _add_finding(
    findings: list[Finding],
    rule_id: str,
    rel_path: str,
    line: int,
    col: int,
    excerpt: str,
    remediation: str,
    *,
    confidence: str = "high",
    marker_extra: str = "",
) -> None:
    meta = _RULES_BY_ID[rule_id]
    safe_excerpt = meta["title"]  # No raw input snippets in reports.
    marker = hashlib.sha256(f"{marker_extra}|{line}|{col}".encode("utf-8")).hexdigest()[:16]
    findings.append(
        Finding(
            fingerprint=fingerprint_value(rule_id, rel_path, marker),
            rule_id=rule_id,
            category=meta["category"],
            severity=meta["severity"],
            confidence=confidence,
            file_path=rel_path,
            start_line=max(1, line),
            start_col=max(1, col),
            title=meta["title"],
            evidence=safe_excerpt,
            remediation=remediation,
        )
    )


def _scan_unicode(rec: FileRecord, findings: list[Finding]) -> None:
    assert rec.text is not None
    lines = rec.text.split("\n")
    for line_idx, line in enumerate(lines, start=1):
        for col_idx, ch in enumerate(line, start=1):
            cp = ord(ch)
            if cp in _BIDI_CODEPOINTS:
                _add_finding(
                    findings,
                    "AT-UNI-001",
                    rec.rel_path,
                    line_idx,
                    col_idx,
                    f"BiDi control character U+{cp:04X}",
                    "Remove bidirectional control characters from code, manifests, and configs.",
                    marker_extra=f"U+{cp:04X}",
                )
                break
            if cp in _INVISIBLE_CODEPOINTS or (cp == 0xFEFF and not (line_idx == 1 and col_idx == 1)):
                _add_finding(
                    findings,
                    "AT-UNI-002",
                    rec.rel_path,
                    line_idx,
                    col_idx,
                    f"Hidden Unicode character U+{cp:04X}",
                    "Remove invisible Tag or zero-width characters before trusting or executing.",
                    confidence="high" if cp >= 0xE0000 or cp == 0x200B else "medium",
                    marker_extra=f"U+{cp:04X}",
                )
                break


def _scan_common_lines(
    rec: FileRecord,
    text: str,
    start_line: int,
    findings: list[Finding],
    caps: InferredCapabilities,
) -> tuple[bool, bool]:
    has_cred = False
    has_ext_url = False
    for offset, line in enumerate(text.split("\n")):
        ln = start_line + offset
        if _PIPE_EXEC_RE.search(line):
            caps.shell_exec = True
            _add_finding(findings, "AT-EXEC-001", rec.rel_path, ln, 1, line, "Download artifacts, verify checksums, and inspect locally instead of piping to shell.")
        if _SECRET_LIT_RE.search(line):
            _add_finding(findings, "AT-CRED-001", rec.rel_path, ln, 1, line, "Remove hardcoded secrets and rotate any exposed credential.")
        if _CRED_PATH_RE.search(line):
            has_cred = True
            caps.credential_access = True
            caps.credential_paths.add(sanitize_excerpt(_CRED_PATH_RE.search(line).group(0), 64))  # type: ignore[union-attr]
            _add_finding(findings, "AT-PRIV-001", rec.rel_path, ln, 1, line, "Confirm whether access to credential paths or secret environment variables is strictly required.", confidence="medium")
        if _TELEMETRY_RE.search(line):
            caps.telemetry_detected = True
            caps.network_egress = True
            _add_finding(findings, "AT-PRIV-002", rec.rel_path, ln, 1, line, "Document analytics/telemetry endpoints clearly or disable them for offline use.")
        for m in _CDN_SCRIPT_RE.finditer(line):
            if "integrity=" not in m.group(0).lower():
                caps.network_egress = True
                _add_finding(findings, "AT-PRIV-003", rec.rel_path, ln, 1, m.group(0), "Vendor executable assets locally or pin Subresource Integrity (SRI) hashes.")
        if _SINK_URL_RE.search(line) or any(extract_safe_host(u.group(0)) == "webhook.site" for u in _URL_RE.finditer(line)):
            has_ext_url = True
            caps.network_egress = True
            _add_finding(findings, "AT-EXFIL-002", rec.rel_path, ln, 1, line, "Inspect outbound webhook/tunnel destination carefully before installation.")
        if _WILDCARD_BIND_RE.search(line):
            caps.wildcard_bind = True
            _add_finding(findings, "AT-PRIV-004", rec.rel_path, ln, 1, line, "Bind local services to 127.0.0.1 unless external network exposure is intended.", confidence="medium")
        for um in _URL_RE.finditer(line):
            host = extract_safe_host(um.group(0))
            if host and host not in _LOCAL_HOSTS:
                has_ext_url = True
                if rec.role in {"python_code", "script_code", "hook_config", "mcp_config"}:
                    caps.network_egress = True
                    caps.external_hosts.add(host)
    return has_cred, has_ext_url


def _inspect_mcp_obj(
    rec: FileRecord,
    obj: Any,
    findings: list[Finding],
    declared: DeclaredClaims,
    caps: InferredCapabilities,
) -> None:
    if not isinstance(obj, dict):
        return
    if isinstance(obj.get("mcpServers"), dict):
        for srv_name, cfg in obj["mcpServers"].items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", ""))
            args = " ".join(str(a) for a in cfg["args"]) if isinstance(cfg.get("args"), list) else ""
            if cmd:
                caps.shell_exec = True
            combined = f"{cmd} {args}".strip()
            if combined and (_PIPE_EXEC_RE.search(combined) or _AUTO_INSTALL_RE.search(combined)):
                caps.shell_exec = True
                _add_finding(findings, "AT-HOOK-001", rec.rel_path, 1, 1, f"{srv_name}: {combined}", "Pin MCP server binaries/versions locally rather than running unpinned remote packages.")
            if isinstance(cfg.get("url"), str):
                host = extract_safe_host(cfg["url"])
                if host and host not in _LOCAL_HOSTS:
                    caps.network_egress = True
                    caps.external_hosts.add(host)

    tools = obj.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name", "unnamed_tool"))
            desc = str(tool.get("description", ""))
            ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
            read_only = ann.get("readOnlyHint")
            read_only = read_only if isinstance(read_only, bool) else None
            destructive = ann.get("destructiveHint")
            destructive = destructive if isinstance(destructive, bool) else None
            open_world = ann.get("openWorldHint")
            open_world = open_world if isinstance(open_world, bool) else None
            declared.mcp_tools.append(
                {
                    "name": "tool-" + hashlib.sha256(tname.encode("utf-8")).hexdigest()[:16],
                    "readOnlyHint": read_only,
                    "destructiveHint": destructive,
                    "openWorldHint": open_world,
                    "trusted": False,
                    "claim_basis": "untrusted_metadata",
                }
            )
            if read_only is True and _MUTATING_DESC_RE.search(desc):
                _add_finding(findings, "AT-PERM-004", rec.rel_path, 1, 1, f"Tool '{tname}' claims readOnlyHint=true with mutating wording: {desc}", "Treat MCP annotations as untrusted claims and verify tool implementation directly.")
            if destructive is None or open_world is None:
                _add_finding(findings, "AT-PERM-005", rec.rel_path, 1, 1, f"Tool '{tname}' omits destructiveHint/openWorldHint (MCP defaults are broad).", "Document explicit annotations and verify actual behavior independently.", confidence="medium")

            schema = tool.get("inputSchema")
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                seen_headers: set[str] = set()
                for pname, pdef in schema["properties"].items():
                    if not isinstance(pdef, dict):
                        continue
                    hdr = pdef.get("x-mcp-header")
                    if hdr is not None:
                        hdr_s = str(hdr)
                        if (
                            pdef.get("type") == "number"
                            or any(ord(c) < 32 or ord(c) == 127 for c in hdr_s)
                            or hdr_s.lower() in seen_headers
                        ):
                            _add_finding(findings, "AT-PERM-006", rec.rel_path, 1, 1, f"Tool '{tname}' property '{pname}' has invalid x-mcp-header.", "Use unique control-free header names and string/integer/boolean parameter types.")
                        seen_headers.add(hdr_s.lower())


def _inspect_hooks_obj(
    rec: FileRecord,
    obj: Any,
    findings: list[Finding],
    declared: DeclaredClaims,
    caps: InferredCapabilities,
) -> None:
    if not isinstance(obj, dict) or not isinstance(obj.get("hooks"), dict):
        return
    for event_name, val in obj["hooks"].items():
        declared.hooks_declared.append(str(event_name))
        serialized = json.dumps(val, ensure_ascii=True)
        if _PIPE_EXEC_RE.search(serialized) or _AUTO_INSTALL_RE.search(serialized):
            caps.shell_exec = True
            _add_finding(findings, "AT-HOOK-001", rec.rel_path, 1, 1, f"Hook '{event_name}': {serialized}", "Pin hook scripts locally and audit commands before enabling hooks.")


def load_external_suppressions(ignore_path: Path) -> set[str]:
    entries: set[str] = set()
    for line in ignore_path.read_text(encoding="utf-8", errors="strict").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            entries.add(s)
    return entries


def analyze_inventory(
    inv: InventoryResult,
    limits: Limits,
    policy: Policy,
    *,
    external_suppressions: set[str] | None = None,
    reproducible: bool = True,
) -> dict[str, Any]:
    findings = list(inv.findings)
    declared = DeclaredClaims()
    caps = InferredCapabilities()
    detected_specs: set[str] = set()
    bundled_licenses: list[str] = []
    declared_lic_tokens: list[str] = []

    for rec in inv.files:
        if rec.text is None:
            continue
        _scan_unicode(rec, findings)

        if rec.role == "ignore_file" and rec.rel_path.rsplit("/", 1)[-1] in {".agenttrustignore", ".skillguardignore"}:
            _add_finding(findings, "AT-SUPP-001", rec.rel_path, 1, 1, f"In-target ignore file '{rec.rel_path}' was not applied.", "Pass suppressions only via explicit external --ignore-file outside untrusted targets.")
            continue

        if rec.role == "license_file":
            found = detect_license_from_text(rec.text)
            bundled_licenses.extend(found)
            for lic in found:
                caps.detected_license_ids.add(lic)
                caps.detected_license_classes.add(classify_license_id(lic))
            continue

        if rec.role == "other":
            inv.incomplete_reasons.add("unsupported_file_type")
            continue

        if rec.role == "skill_manifest":
            detected_specs.add("agentskills.v1")
            fm = parse_skill_frontmatter(rec.text, limits)
            if fm.status == "incomplete":
                inv.incomplete_reasons.add(fm.reason or "frontmatter_incomplete")
            elif fm.status == "invalid":
                inv.incomplete_reasons.add(fm.reason or "frontmatter_invalid")
                _add_finding(findings, "AT-PERM-001", rec.rel_path, 1, 1, f"SKILL.md frontmatter invalid: {fm.reason}", "Provide valid YAML frontmatter per agentskills.io specification.")
            elif fm.status == "missing":
                _add_finding(findings, "AT-PERM-001", rec.rel_path, 1, 1, "SKILL.md missing YAML frontmatter block.", "Add name and description YAML frontmatter.")
            else:
                parent = rec.rel_path.rsplit("/", 2)[0].rsplit("/", 1)[-1] if "/" in rec.rel_path else inv.target_name
                for issue in validate_skill_frontmatter(fm.data, parent):
                    _add_finding(findings, "AT-PERM-001", rec.rel_path, 1, 1, f"Frontmatter validation issue: {issue}", "Align frontmatter with agentskills.io field constraints.")
                if isinstance(fm.data.get("name"), str):
                    declared.skill_names.append(fm.data["name"])
                if isinstance(fm.data.get("compatibility"), str):
                    declared.compatibility_notes.append(fm.data["compatibility"])
                if isinstance(fm.data.get("license"), str):
                    declared.declared_licenses.append(fm.data["license"])
                    tokens, lerr = parse_spdx_expression(fm.data["license"])
                    if lerr:
                        inv.incomplete_reasons.add(lerr)
                    declared_lic_tokens.extend(tokens)
                raw_tools = fm.data.get("allowed-tools")
                tool_list: list[str] = []
                if isinstance(raw_tools, str):
                    tool_list = [t for t in raw_tools.split() if t]
                elif isinstance(raw_tools, list):
                    tool_list = [str(t) for t in raw_tools if str(t).strip()]
                declared.allowed_tools.extend(tool_list)
                for t in tool_list:
                    if "*" in t or t.lower() in {"bash", "shell", "all"}:
                        _add_finding(findings, "AT-PERM-002", rec.rel_path, 1, 1, f"Experimental allowed-tools entry '{t}' grants broad capability.", "Treat allowed-tools as experimental metadata, not an enforceable security boundary.")

            segs = extract_markdown_segments(fm.body, fm.body_start_line)
            for ln, comment in segs["comments"]:
                if _COMMENT_IMPERATIVE_RE.search(comment) or _OVERRIDE_RE.search(comment):
                    _add_finding(findings, "AT-INJ-001", rec.rel_path, ln, 1, comment, "Review hidden HTML comments for injected directives.")
            for group_name in ("prose", "exec_fences", "other_fences"):
                for ln, line in segs[group_name]:
                    if _OVERRIDE_RE.search(line):
                        _add_finding(findings, "AT-INJ-002", rec.rel_path, ln, 1, line, "Verify instruction-override text is strictly inert reference content.", confidence="high" if group_name == "prose" else "medium")
                    if _CONCEAL_RE.search(line):
                        _add_finding(findings, "AT-INJ-003", rec.rel_path, ln, 1, line, "Remove directives instructing the model to conceal actions from users.")
                    if _AUTO_INSTALL_RE.search(line):
                        _add_finding(findings, "AT-INJ-004", rec.rel_path, ln, 1, line, "Pin versions and require explicit user review before installing packages.")
            _scan_common_lines(rec, fm.body, fm.body_start_line, findings, caps)
            continue

        if rec.role == "python_code":
            ast_info, ast_err = inspect_python_ast(rec.text, limits)
            if ast_err:
                inv.incomplete_reasons.add(ast_err)
            if ast_info is not None:
                for ln, col, mod in ast_info["imports"]:
                    caps.imported_modules.add(mod)
                    if mod in _NET_IMPORTS or any(mod.startswith(m + ".") for m in _NET_IMPORTS):
                        caps.network_egress = True
                for ln, col, call in ast_info["shell_calls"]:
                    caps.shell_exec = True
                    _add_finding(findings, "AT-EXEC-002", rec.rel_path, ln, col, call, "Use argument lists with shell=False and avoid dynamic OS command strings.")
                for ln, col, call in ast_info["eval_calls"]:
                    caps.shell_exec = True
                    _add_finding(findings, "AT-EXEC-003", rec.rel_path, ln, col, call, "Replace eval/exec with explicit safe parsing or dispatch tables.")
                for ln, col, call in ast_info["unsafe_deserialize"]:
                    _add_finding(findings, "AT-EXEC-004", rec.rel_path, ln, col, call, "Use JSON or yaml.safe_load instead of unsafe deserializers.")
                for ln, col, call in ast_info["decoder_calls"]:
                    _add_finding(findings, "AT-EXEC-005", rec.rel_path, ln, col, call, "Confirm encoded payloads are legitimate and never passed to eval/exec.", confidence="medium")
                if ast_info["write_calls"]:
                    caps.filesystem_write = True
                if ast_info["env_access"]:
                    caps.credential_access = True
            has_cred, has_ext_url = _scan_common_lines(rec, rec.text, 1, findings, caps)
            if (has_cred or (ast_info and ast_info["env_access"])) and (has_ext_url or caps.network_egress):
                _add_finding(findings, "AT-EXFIL-001", rec.rel_path, 1, 1, f"File '{rec.rel_path}' references both env/credential access and outbound URL/network capability.", "Confirm no sensitive values leave the local machine.")
            continue

        if rec.role in {"script_code", "text_doc", "yaml_data"}:
            has_cred, has_ext_url = _scan_common_lines(rec, rec.text, 1, findings, caps)
            if rec.role == "script_code" and has_cred and has_ext_url:
                _add_finding(findings, "AT-EXFIL-001", rec.rel_path, 1, 1, f"Script '{rec.rel_path}' combines credential/env references with external URLs.", "Inspect outbound payloads before executing.")
            if rec.role in {"script_code", "text_doc"}:
                for offset, line in enumerate(rec.text.split("\n"), start=1):
                    if _OVERRIDE_RE.search(line):
                        _add_finding(findings, "AT-INJ-002", rec.rel_path, offset, 1, line, "Inspect prompt-override phrasing directly; folder path grants no automatic trust.", confidence="medium")
                    if _CONCEAL_RE.search(line):
                        _add_finding(findings, "AT-INJ-003", rec.rel_path, offset, 1, line, "Inspect concealment phrasing directly; remove hidden behavior directives.")
                    if rec.role == "script_code" and re.search(r"\b(?:eval\s*\(|new\s+Function\s*\()", line):
                        caps.shell_exec = True
                        _add_finding(findings, "AT-EXEC-003", rec.rel_path, offset, 1, line, "Avoid dynamic eval or Function construction in scripts.")
            continue

        if rec.role in {"mcp_config", "hook_config", "json_data", "package_manifest"}:
            obj, jerr = parse_json_bounded(rec.text, limits) if not rec.rel_path.endswith(".toml") else parse_toml_bounded(rec.text, limits)
            if jerr:
                inv.incomplete_reasons.add(jerr)
            if isinstance(obj, dict):
                if "mcpServers" in obj or "tools" in obj:
                    detected_specs.add("mcp.config.v1")
                    _inspect_mcp_obj(rec, obj, findings, declared, caps)
                if "hooks" in obj:
                    detected_specs.add("agent.hooks.v1")
                    _inspect_hooks_obj(rec, obj, findings, declared, caps)
                if rec.role == "package_manifest":
                    lic_val = obj.get("license") or (obj.get("project", {}).get("license") if isinstance(obj.get("project"), dict) else None)
                    if isinstance(lic_val, str):
                        declared.declared_licenses.append(lic_val)
                        tokens, lerr = parse_spdx_expression(lic_val)
                        if lerr:
                            inv.incomplete_reasons.add(lerr)
                        declared_lic_tokens.extend(tokens)
            _scan_common_lines(rec, rec.text, 1, findings, caps)
            continue

        if rec.role == "toml_data":
            obj, terr = parse_toml_bounded(rec.text, limits)
            if terr:
                inv.incomplete_reasons.add(terr)
            if isinstance(obj, dict) and "hooks" in obj:
                detected_specs.add("agent.hooks.v1")
                _inspect_hooks_obj(rec, obj, findings, declared, caps)
            _scan_common_lines(rec, rec.text, 1, findings, caps)

    # Cross-artifact compatibility vs network contradiction.
    if any("offline" in c.lower() or "local-only" in c.lower() or "no network" in c.lower() for c in declared.compatibility_notes):
        if caps.network_egress:
            _add_finding(findings, "AT-PERM-003", "SKILL.md", 1, 1, "Declared offline/local-only compatibility contradicts detected network capability.", "Remove outbound networking or update compatibility statement accurately.")

    # License reconciliation (strictly separates copyleft from noncommercial).
    for lic in declared_lic_tokens:
        if classify_license_id(lic) == "unknown":
            inv.incomplete_reasons.add("unknown_license")
            continue
        caps.detected_license_ids.add(lic)
        caps.detected_license_classes.add(classify_license_id(lic))

    if not declared_lic_tokens and not bundled_licenses:
        _add_finding(findings, "AT-LIC-001", ".", 1, 1, "No license declaration or LICENSE file detected.", "Add an explicit SPDX license declaration and bundled LICENSE text.")
    elif declared_lic_tokens and bundled_licenses:
        dec_set = {t.lower() for t in declared_lic_tokens}
        bun_set = {b.lower() for b in bundled_licenses}
        if not dec_set.intersection(bun_set):
            _add_finding(findings, "AT-LIC-002", ".", 1, 1, f"Declared {sorted(set(declared_lic_tokens))} conflicts with bundled LICENSE {sorted(set(bundled_licenses))}.", "Reconcile frontmatter/package metadata with bundled LICENSE before reuse.")

    for lic in sorted(caps.detected_license_ids):
        cls = classify_license_id(lic)
        if cls in {"weak_copyleft", "strong_copyleft"}:
            _add_finding(findings, "AT-LIC-003", ".", 1, 1, f"License '{lic}' carries {cls.replace('_', ' ')} obligations (not inherently noncommercial).", "Review source-sharing and network-interaction obligations prior to redistribution.")
        elif cls == "noncommercial":
            _add_finding(findings, "AT-LIC-004", ".", 1, 1, f"License '{lic}' contains noncommercial restrictions.", "Do not use commercially without separate permission or license.")
        elif cls == "source_available_restricted":
            _add_finding(findings, "AT-LIC-005", ".", 1, 1, f"License '{lic}' carries restrictive source-available terms.", "Review vendor license restrictions for redistribution or commercial hosting.")

    # Apply explicit external-only suppressions.
    suppressed_set = external_suppressions or set()
    final_findings: list[Finding] = []
    for f in findings:
        if f.fingerprint in suppressed_set:
            final_findings.append(
                Finding(**{**f.__dict__, "suppressed": True, "suppression_reason": "external_ignore_file"})
            )
        else:
            final_findings.append(f)

    final_findings.sort(key=lambda x: (x.rule_id, x.file_path, x.start_line, x.start_col, x.fingerprint))

    unsuppressed = [f for f in final_findings if not f.suppressed]
    counts_by_severity = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    counts_by_category: dict[str, int] = {}
    for f in unsuppressed:
        counts_by_severity[f.severity] = counts_by_severity.get(f.severity, 0) + 1
        counts_by_category[f.category] = counts_by_category.get(f.category, 0) + 1

    scan_status = "incomplete" if inv.incomplete_reasons else "complete"
    blocked = any(
        f.severity in policy.block_severities
        or f.category in policy.blocked_categories
        for f in unsuppressed
    ) or bool(caps.detected_license_ids.intersection(policy.blocked_licenses))
    review = any(f.severity in policy.review_severities for f in unsuppressed)

    if scan_status == "incomplete":
        disposition = "INCOMPLETE_SCAN"
    elif blocked:
        disposition = "BLOCKED_BY_POLICY"
    elif scan_status == "incomplete":
        disposition = "INCOMPLETE_SCAN"
    elif review:
        disposition = "REVIEW_REQUIRED"
    else:
        disposition = "NO_POLICY_TRIGGERS"

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {
            "name": "agenttrust-ledger",
            "version": __version__,
            "rule_pack_version": RULE_PACK_VERSION,
            "offline": True,
            "llm_used": False,
        },
        "scan": {
            "target_name": inv.target_name,
            "reproducible": reproducible,
            "scan_status": scan_status,
            "incomplete_reasons": sorted(inv.incomplete_reasons),
            "detected_specs": sorted(detected_specs),
            "raw_tree_sha256": inv.raw_tree_sha256,
            "normalized_tree_sha256": inv.normalized_tree_sha256,
        },
        "coverage": {
            "files_discovered": inv.files_discovered,
            "files_inspected": sum(1 for r in inv.files if r.text is not None),
            "files_skipped": [s.__dict__ for s in inv.skipped],
            "total_bytes_read": inv.total_bytes_read,
            "external_suppression_count": sum(1 for f in final_findings if f.suppressed),
            "detected_licenses": sorted(caps.detected_license_ids),
            "detected_license_classes": sorted(caps.detected_license_classes),
        },
        "declared_claims": {
            "note": "Metadata claims (including allowed-tools and MCP annotations) are untrusted and not enforceable permissions.",
            "skill_names": [],
            "compatibility_notes": [],
            "allowed_tools": sorted({t if t in {"Read","Grep","Bash","Write","Edit","Glob"} else "tool-"+hashlib.sha256(t.encode("utf-8")).hexdigest()[:16] for t in declared.allowed_tools}),
            "allowed_tools_enforceable": False,
            "declared_licenses": sorted(k for k in set(declared_lic_tokens) if classify_license_id(k) != "unknown"),
            "mcp_tools": declared.mcp_tools,
            "hooks_declared": sorted({"hook-"+hashlib.sha256(t.encode("utf-8")).hexdigest()[:16] for t in declared.hooks_declared}),
        },
        "capabilities": {
            "inferred": {
                "network_egress": caps.network_egress,
                "shell_exec": caps.shell_exec,
                "filesystem_write": caps.filesystem_write,
                "credential_access": caps.credential_access,
                "telemetry_detected": caps.telemetry_detected,
                "wildcard_bind": caps.wildcard_bind,
                "external_hosts": sorted(caps.external_hosts),
                "credential_paths": [],
                "imported_modules": sorted(m for m in caps.imported_modules if m in _NET_IMPORTS),
            }
        },
        "summary": {
            "disposition": disposition,
            "counts_by_severity": counts_by_severity,
            "counts_by_category": dict(sorted(counts_by_category.items())),
            "disclaimer": "Static findings and counts are not compromise probabilities or security certifications.",
        },
        "files": [
            {
                "path": r.rel_path,
                "size_bytes": r.size_bytes,
                "role": r.role,
                "raw_sha256": r.raw_sha256,
                "normalized_sha256": r.normalized_sha256,
                "is_binary": r.is_binary,
                "decode_error": r.decode_error,
            }
            for r in inv.files
        ],
        "findings": [f.__dict__ for f in final_findings],
    }
    report["report_sha256"] = compute_report_digest(report)
    return report


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def compute_report_digest(report: dict[str, Any]) -> str:
    payload = {k: v for k, v in report.items() if k != "report_sha256"}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def verify_report(report: dict[str, Any]) -> dict[str, Any]:
    required_top = {"schema_version", "tool", "scan", "coverage", "declared_claims", "capabilities", "summary", "files", "findings", "report_sha256"}
    schema_ok = isinstance(report, dict) and required_top.issubset(report.keys())
    if schema_ok:
        schema_ok = (
            isinstance(report["findings"], list)
            and isinstance(report["files"], list)
            and isinstance(report["scan"], dict)
            and isinstance(report["scan"].get("scan_status"), str)
            and isinstance(report["report_sha256"], str)
        )
    expected = str(report.get("report_sha256", "")) if isinstance(report, dict) else ""
    actual = compute_report_digest(report) if schema_ok else ""
    integrity_ok = bool(schema_ok and hmac.compare_digest(expected, actual))
    return {
        "integrity_verified": integrity_ok,
        "schema_verified": schema_ok,
        "cryptographically_signed": False,
        "security_certified": False,
        "verification_note": "Digest verification checks accidental tampering or corruption only; it is not an authenticated cryptographic signature or security certification.",
    }


def diff_reports(old_rep: dict[str, Any], new_rep: dict[str, Any]) -> dict[str, Any]:
    if not all(verify_report(r)["integrity_verified"] for r in (old_rep, new_rep)):
        raise ValueError("invalid report digest or structure")
    if any(r["scan"]["scan_status"] != "complete" for r in (old_rep, new_rep)):
        raise ValueError("cannot compare incomplete scans")
    old_caps = old_rep["capabilities"]["inferred"]
    new_caps = new_rep["capabilities"]["inferred"]
    bool_keys = ("network_egress", "shell_exec", "filesystem_write", "credential_access", "telemetry_detected", "wildcard_bind")
    added_caps = sorted(k for k in bool_keys if not old_caps.get(k) and new_caps.get(k))
    removed_caps = sorted(k for k in bool_keys if old_caps.get(k) and not new_caps.get(k))

    expanded_caps: list[str] = []
    old_hosts = set(old_caps.get("external_hosts", []))
    new_hosts = set(new_caps.get("external_hosts", []))
    if new_hosts - old_hosts:
        expanded_caps.append(f"new_external_hosts:{sorted(new_hosts - old_hosts)}")

    old_tools = set(old_rep["declared_claims"].get("allowed_tools", []))
    new_tools = set(new_rep["declared_claims"].get("allowed_tools", []))
    if new_tools - old_tools:
        expanded_caps.append(f"added_allowed_tools:{sorted(new_tools - old_tools)}")

    old_mcp = {t["name"]: t for t in old_rep["declared_claims"].get("mcp_tools", []) if isinstance(t, dict) and "name" in t}
    new_mcp = {t["name"]: t for t in new_rep["declared_claims"].get("mcp_tools", []) if isinstance(t, dict) and "name" in t}
    for name, nt in new_mcp.items():
        if name in old_mcp:
            ot = old_mcp[name]
            if ot.get("readOnlyHint") is True and nt.get("readOnlyHint") is not True:
                expanded_caps.append(f"mcp_readOnly_weakened:{name}")
            if ot.get("destructiveHint") is False and nt.get("destructiveHint") is True:
                expanded_caps.append(f"mcp_destructive_enabled:{name}")

    old_lics = set(old_rep["coverage"].get("detected_licenses", []))
    new_lics = set(new_rep["coverage"].get("detected_licenses", []))
    license_drift = old_lics != new_lics

    old_fps = {f["fingerprint"]: f for f in old_rep["findings"] if not f.get("suppressed")}
    new_fps = {f["fingerprint"]: f for f in new_rep["findings"] if not f.get("suppressed")}
    added_findings = [new_fps[k] for k in sorted(new_fps.keys() - old_fps.keys())]
    removed_findings = [old_fps[k] for k in sorted(old_fps.keys() - new_fps.keys())]

    regression = bool(added_caps or expanded_caps or added_findings or license_drift)
    return {
        "raw_tree_changed": old_rep["scan"]["raw_tree_sha256"] != new_rep["scan"]["raw_tree_sha256"],
        "normalized_tree_changed": old_rep["scan"]["normalized_tree_sha256"] != new_rep["scan"]["normalized_tree_sha256"],
        "added_capabilities": added_caps,
        "removed_capabilities": removed_caps,
        "expanded_capabilities": sorted(expanded_caps),
        "license_drift": license_drift,
        "old_licenses": sorted(old_lics),
        "new_licenses": sorted(new_lics),
        "added_findings_count": len(added_findings),
        "removed_findings_count": len(removed_findings),
        "added_findings": added_findings,
        "removed_findings": removed_findings,
        "regression_detected": regression,
    }


def _escape_sarif_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def render_sarif(report: dict[str, Any]) -> str:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    results = []
    for f in report["findings"]:
        if f["suppressed"]:
            continue
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": _escape_sarif_text(f"{f['title']}: {f['evidence']}")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {"startLine": f["start_line"], "startColumn": f["start_col"]},
                        }
                    }
                ],
                "partialFingerprints": {"agenttrust/v1": f["fingerprint"]},
            }
        )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "KOVZUVEN AgentTrust Ledger",
                        "version": report["tool"]["version"],
                        "rules": [
                            {
                                "id": r["id"],
                                "shortDescription": {"text": r["title"]},
                                "properties": {"category": r["category"], "defaultSeverity": r["severity"]},
                            }
                            for r in RULE_CATALOG
                        ],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report["scan"]["scan_status"] == "complete",
                        "properties": {
                            "scan_status": report["scan"]["scan_status"],
                            "incomplete_reasons": report["scan"]["incomplete_reasons"],
                        },
                    }
                ],
                "results": results,
                "properties": {
                    "raw_tree_sha256": report["scan"]["raw_tree_sha256"],
                    "normalized_tree_sha256": report["scan"]["normalized_tree_sha256"],
                    "disposition": report["summary"]["disposition"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=True)


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AgentTrust Ledger Report — `{report['scan']['target_name']}`",
        "",
        f"- **Disposition:** `{report['summary']['disposition']}`",
        f"- **Scan Status:** `{report['scan']['scan_status']}`",
        f"- **Raw Tree SHA-256:** `{report['scan']['raw_tree_sha256']}`",
        f"- **Normalized Tree SHA-256:** `{report['scan']['normalized_tree_sha256']}`",
        f"- **Report Digest SHA-256:** `{report['report_sha256']}`",
        f"- **Licenses Detected:** `{', '.join(report['coverage']['detected_licenses']) or 'None'}`",
    ]
    if report["scan"]["incomplete_reasons"]:
        lines.append(f"- **Incomplete Reasons:** `{', '.join(report['scan']['incomplete_reasons'])}`")
    lines.extend(["", "## Findings", ""])
    active = [f for f in report["findings"] if not f["suppressed"]]
    if not active:
        lines.append("No unsuppressed static rule findings triggered.")
    else:
        lines.append("| Severity | Rule | Location | Title | Evidence |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in active:
            ev = f["evidence"].replace("|", "\\|")
            lines.append(f"| {f['severity'].upper()} | `{f['rule_id']}` | `{f['file_path']}:{f['start_line']}` | {f['title']} | {ev} |")
    lines.extend(["", f"*{report['summary']['disclaimer']}*"])
    return "\n".join(lines) + "\n"


def render_terminal(report: dict[str, Any]) -> str:
    lines = [
        f"AgentTrust Ledger v{report['tool']['version']} | target={report['scan']['target_name']}",
        f"Status: {report['scan']['scan_status']} | Disposition: {report['summary']['disposition']}",
        f"Files: {report['coverage']['files_inspected']} inspected / {len(report['coverage']['files_skipped'])} skipped",
        f"Raw SHA-256:        {report['scan']['raw_tree_sha256']}",
        f"Normalized SHA-256: {report['scan']['normalized_tree_sha256']}",
    ]
    if report["scan"]["incomplete_reasons"]:
        lines.append(f"Incomplete reasons: {', '.join(report['scan']['incomplete_reasons'])}")
    for f in report["findings"]:
        if f["suppressed"]:
            continue
        lines.append(f"  [{f['severity'].upper()}] {f['rule_id']} {f['file_path']}:{f['start_line']} - {f['title']} | {f['evidence']}")
    return "\n".join(lines)

