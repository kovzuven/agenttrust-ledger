from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path

from .models import FileRecord, Finding, InventoryResult, Limits, SkippedItem
from .redact import fingerprint_value

_SKIP_DIR_NAMES = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})
_EXECUTABLE_BINARY_EXTS = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".pyd", ".pyc", ".wasm", ".bin", ".bat", ".msi"}
)


def is_reparse_or_symlink(path: Path) -> bool:
    """Reject symlinks, NTFS junctions, and other filesystem reparse points."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    # Note: on Windows this also rejects NTFS junctions and cloud reparse stubs.
    return bool(file_attrs & reparse_flag)


def classify_artifact_role(rel_path: str) -> str:
    """Classify artifact type without applying folder-based trust or suppression."""
    lower = rel_path.lower()
    name = lower.rsplit("/", 1)[-1]
    if name == "skill.md":
        return "skill_manifest"
    if name.startswith("license") or name.startswith("copying") or name == "notice":
        return "license_file"
    if name in {".agenttrustignore", ".skillguardignore", ".gitignore"}:
        return "ignore_file"
    if "mcp" in name and name.endswith(".json"):
        return "mcp_config"
    if name in {"settings.json", "settings.local.json", "hooks.json", "hooks.toml"}:
        return "hook_config"
    if name == "pyproject.toml" or name == "package.json":
        return "package_manifest"
    if name.endswith(".py"):
        return "python_code"
    if name.endswith((".sh", ".bash", ".zsh", ".ps1", ".psm1", ".cmd", ".bat", ".js", ".ts", ".mjs", ".cjs")):
        return "script_code"
    if name.endswith((".md", ".markdown", ".txt")):
        return "text_doc"
    if name.endswith(".json"):
        return "json_data"
    if name.endswith(".toml"):
        return "toml_data"
    if name.endswith((".yaml", ".yml")):
        return "yaml_data"
    return "other"


def _make_fs_finding(rule_id: str, severity: str, rel_path: str, title: str, evidence: str, remediation: str) -> Finding:
    return Finding(
        fingerprint=fingerprint_value(rule_id, rel_path, title),
        rule_id=rule_id,
        category="filesystem",
        severity=severity,
        confidence="high",
        file_path=rel_path,
        start_line=1,
        start_col=1,
        title=title,
        evidence=evidence,
        remediation=remediation,
    )


def walk_target(target_path: Path, limits: Limits) -> InventoryResult:
    if is_reparse_or_symlink(target_path):
        raise ValueError("Target root is a symlink, junction, or reparse point and is rejected.")
    if not target_path.exists():
        raise ValueError("Target path does not exist.")

    if any(is_reparse_or_symlink(p) for p in target_path.absolute().parents):
        raise ValueError("Target ancestor is a link or reparse point.")
    root = target_path.resolve(strict=True)
    if not (root.is_file() or root.is_dir()):
        raise ValueError("Target must be a regular file or directory.")
    result = InventoryResult(target_name=root.name or "target")
    deadline = time.monotonic() + limits.timeout_seconds

    if root.is_file():
        _ingest_file(root, root.parent, root.name, limits, result)
    else:
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            if time.monotonic() > deadline:
                result.incomplete_reasons.add("timeout_exceeded")
                break
            current_dir, depth = stack.pop()
            if depth > limits.max_depth:
                rel_dir = current_dir.relative_to(root).as_posix()
                result.skipped.append(SkippedItem(rel_dir, "max_depth_exceeded"))
                result.incomplete_reasons.add("max_depth_exceeded")
                continue

            try:
                with os.scandir(current_dir) as it:
                    from itertools import islice
                    entries = sorted(islice(it, limits.max_files + 1), key=lambda e: e.name)
                    if len(entries) > limits.max_files:
                        result.incomplete_reasons.add("directory_entry_limit")
                        entries = entries[:limits.max_files]
            except OSError:
                rel_dir = "." if current_dir == root else current_dir.relative_to(root).as_posix()
                result.skipped.append(SkippedItem(rel_dir, "directory_unreadable"))
                result.incomplete_reasons.add("directory_unreadable")
                continue

            subdirs: list[tuple[Path, int]] = []
            for entry in entries:
                if time.monotonic() > deadline:
                    result.incomplete_reasons.add("timeout_exceeded")
                    break
                entry_path = Path(entry.path)
                rel_path = entry_path.relative_to(root).as_posix()

                if is_reparse_or_symlink(entry_path):
                    result.skipped.append(SkippedItem(rel_path, "reparse_or_symlink_rejected"))
                    result.incomplete_reasons.add("reparse_or_symlink_rejected")
                    result.findings.append(
                        _make_fs_finding(
                            "AT-FS-001",
                            "high",
                            rel_path,
                            "Symlink, junction, or reparse point rejected",
                            f"Refused to traverse filesystem link at '{rel_path}'.",
                            "Remove links or inspect target separately outside this directory.",
                        )
                    )
                    continue

                try:
                    resolved = entry_path.resolve(strict=False)
                except OSError:
                    result.skipped.append(SkippedItem(rel_path, "path_resolution_failed"))
                    result.incomplete_reasons.add("path_resolution_failed")
                    continue

                if not resolved.is_relative_to(root):
                    result.skipped.append(SkippedItem(rel_path, "root_escape_blocked"))
                    result.incomplete_reasons.add("root_escape_blocked")
                    result.findings.append(
                        _make_fs_finding(
                            "AT-FS-001",
                            "high",
                            rel_path,
                            "Path escape outside target root blocked",
                            f"Entry '{rel_path}' resolves outside the scan root.",
                            "Ensure all scanned artifacts reside directly within the target root.",
                        )
                    )
                    continue

                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError:
                    result.skipped.append(SkippedItem(rel_path, "stat_failed"))
                    result.incomplete_reasons.add("stat_failed")
                    continue

                if result.files_discovered + len(stack) + len(subdirs) >= limits.max_files:
                    result.incomplete_reasons.add("entry_limit")
                    break
                if is_dir:
                    if entry.name in _SKIP_DIR_NAMES:
                        result.skipped.append(SkippedItem(rel_path, "excluded_vcs_or_cache_dir"))
                        result.incomplete_reasons.add("excluded_directory")
                        continue
                    subdirs.append((entry_path, depth + 1))
                elif is_file:
                    result.files_discovered += 1
                    if len(result.files) >= limits.max_files:
                        result.skipped.append(SkippedItem(rel_path, "max_files_exceeded"))
                        result.incomplete_reasons.add("max_files_exceeded")
                        continue
                    _ingest_file(entry_path, root, rel_path, limits, result)

            for sd in reversed(subdirs):
                stack.append(sd)

    result.files.sort(key=lambda r: r.rel_path)
    result.skipped.sort(key=lambda s: (s.path, s.reason))
    result.raw_tree_sha256 = hashlib.sha256(
        "\n".join(f"{r.rel_path}:{r.raw_sha256}" for r in result.files).encode("utf-8")
    ).hexdigest()
    result.normalized_tree_sha256 = hashlib.sha256(
        "\n".join(
            f"{r.rel_path}:{r.normalized_sha256 or r.raw_sha256}"
            for r in result.files
        ).encode("utf-8")
    ).hexdigest()
    return result


def _ingest_file(
    file_path: Path,
    root: Path,
    rel_path: str,
    limits: Limits,
    result: InventoryResult,
) -> None:
    try:
        st = os.lstat(file_path)
    except OSError:
        result.skipped.append(SkippedItem(rel_path, "stat_failed"))
        result.incomplete_reasons.add("stat_failed")
        return

    if root == file_path.parent and result.files_discovered == 0:
        result.files_discovered = 1

    if not stat.S_ISREG(st.st_mode) or is_reparse_or_symlink(file_path) or st.st_nlink != 1:
        result.incomplete_reasons.add("nonregular_link_or_hardlink")
        return
    if st.st_size > limits.max_file_bytes:
        result.skipped.append(SkippedItem(rel_path, "file_too_large", st.st_size))
        result.incomplete_reasons.add("file_too_large")
        return

    if result.total_bytes_read + st.st_size > limits.max_total_bytes:
        result.skipped.append(SkippedItem(rel_path, "max_total_bytes_exceeded", st.st_size))
        result.incomplete_reasons.add("max_total_bytes_exceeded")
        return

    try:
        fd = os.open(file_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as fh:
            now = os.fstat(fh.fileno())
            if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) or now.st_nlink != 1:
                result.incomplete_reasons.add("file_changed")
                return
            raw = fh.read(min(limits.max_file_bytes, limits.max_total_bytes-result.total_bytes_read) + 1)
    except OSError:
        result.skipped.append(SkippedItem(rel_path, "file_unreadable", st.st_size))
        result.incomplete_reasons.add("file_unreadable")
        return

    if len(raw) > limits.max_file_bytes or result.total_bytes_read + len(raw) > limits.max_total_bytes:
        result.skipped.append(SkippedItem(rel_path, "file_too_large_during_read", len(raw)))
        result.incomplete_reasons.add("file_too_large")
        return

    result.total_bytes_read += len(raw)
    raw_sha = hashlib.sha256(raw).hexdigest()
    role = classify_artifact_role(rel_path)

    if b"\x00" in raw[:8192]:
        ext = Path(rel_path).suffix.lower()
        result.files.append(
            FileRecord(rel_path, len(raw), raw_sha, None, True, False, role, None)
        )
        if ext in _EXECUTABLE_BINARY_EXTS:
            result.incomplete_reasons.add("binary_artifact_not_inspected")
            result.skipped.append(SkippedItem(rel_path, "binary_artifact_not_inspected", len(raw)))
            result.findings.append(
                _make_fs_finding(
                    "AT-FS-002",
                    "medium",
                    rel_path,
                    "Binary or executable artifact skipped",
                    f"Binary file '{rel_path}' ({len(raw)} bytes) cannot be statically audited as text.",
                    "Inspect source code or verify provenance and checksums externally.",
                )
            )
        else:
            result.skipped.append(SkippedItem(rel_path, "binary_asset_skipped", len(raw)))
            result.incomplete_reasons.add("binary_asset_skipped")
        return

    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        result.files.append(
            FileRecord(rel_path, len(raw), raw_sha, None, False, True, role, None)
        )
        result.skipped.append(SkippedItem(rel_path, "utf8_decode_failed", len(raw)))
        result.incomplete_reasons.add("utf8_decode_failed")
        return

    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    norm_sha = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    result.files.append(
        FileRecord(rel_path, len(raw), raw_sha, norm_sha, False, False, role, normalized)
    )

