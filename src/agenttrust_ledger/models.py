from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 1_048_576
    max_frontmatter_bytes: int = 65_536
    max_total_bytes: int = 25_000_000
    max_files: int = 2_000
    max_depth: int = 16
    max_parse_depth: int = 12
    max_ast_nodes: int = 50_000
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class Policy:
    block_severities: frozenset[str] = frozenset({"critical", "high"})
    review_severities: frozenset[str] = frozenset({"medium"})
    blocked_categories: frozenset[str] = frozenset()
    blocked_licenses: frozenset[str] = frozenset()
    block_on_incomplete: bool = False


@dataclass(frozen=True)
class FileRecord:
    rel_path: str
    size_bytes: int
    raw_sha256: str
    normalized_sha256: str | None
    is_binary: bool
    decode_error: bool
    role: str
    text: str | None = None


@dataclass(frozen=True)
class SkippedItem:
    path: str
    reason: str
    size_bytes: int = 0


@dataclass(frozen=True)
class Finding:
    fingerprint: str
    rule_id: str
    category: str
    severity: str
    confidence: str
    file_path: str
    start_line: int
    start_col: int
    title: str
    evidence: str
    remediation: str
    suppressed: bool = False
    suppression_reason: str | None = None


@dataclass
class InventoryResult:
    target_name: str
    files: list[FileRecord] = field(default_factory=list)
    skipped: list[SkippedItem] = field(default_factory=list)
    incomplete_reasons: set[str] = field(default_factory=set)
    findings: list[Finding] = field(default_factory=list)
    raw_tree_sha256: str = ""
    normalized_tree_sha256: str = ""
    total_bytes_read: int = 0
    files_discovered: int = 0


@dataclass
class DeclaredClaims:
    skill_names: list[str] = field(default_factory=list)
    compatibility_notes: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)
    allowed_tools_enforceable: bool = False
    declared_licenses: list[str] = field(default_factory=list)
    mcp_tools: list[dict[str, Any]] = field(default_factory=list)
    hooks_declared: list[str] = field(default_factory=list)


@dataclass
class InferredCapabilities:
    network_egress: bool = False
    shell_exec: bool = False
    filesystem_write: bool = False
    credential_access: bool = False
    telemetry_detected: bool = False
    wildcard_bind: bool = False
    external_hosts: set[str] = field(default_factory=set)
    credential_paths: set[str] = field(default_factory=set)
    imported_modules: set[str] = field(default_factory=set)
    detected_license_ids: set[str] = field(default_factory=set)
    detected_license_classes: set[str] = field(default_factory=set)

