from __future__ import annotations

import ast
import json
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

from .models import Limits

HAS_RUAMEL_YAML = False
_SPDX_LICENSING = None

_SKILL_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_YAML_UNSUPPORTED_RE = re.compile(r"(?:^|\s)(?:&[A-Za-z0-9_-]+|\*[A-Za-z0-9_-]+|!!?[A-Za-z0-9_-]+)")
_FENCE_RE = re.compile(r"^\s*```([A-Za-z0-9_-]*)\s*$")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_PERMISSIVE_IDS = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "CC0-1.0", "0BSD"}
)
_WEAK_COPYLEFT_IDS = frozenset(
    {"MPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later"}
)
_STRONG_COPYLEFT_IDS = frozenset(
    {
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
    }
)
_NONCOMMERCIAL_IDS = frozenset(
    {
        "CC-BY-NC-4.0",
        "CC-BY-NC-SA-4.0",
        "CC-BY-NC-ND-4.0",
        "PolyForm-Noncommercial-1.0.0",
    }
)
_RESTRICTED_IDS = frozenset(
    {"BSL-1.1", "SSPL-1.0", "Elastic-2.0", "Sustainable-Use-License", "All-Rights-Reserved"}
)
_KNOWN_LICENSE_CANON = {
    lic.lower(): lic
    for lic in (
        _PERMISSIVE_IDS
        | _WEAK_COPYLEFT_IDS
        | _STRONG_COPYLEFT_IDS
        | _NONCOMMERCIAL_IDS
        | _RESTRICTED_IDS
    )
}
_KNOWN_LICENSE_CANON.update(
    {
        "apache 2.0": "Apache-2.0",
        "gpl-3.0": "GPL-3.0-only",
        "gplv3": "GPL-3.0-only",
        "agpl-3.0": "AGPL-3.0-only",
        "agplv3": "AGPL-3.0-only",
        "cc by-nc 4.0": "CC-BY-NC-4.0",
        "cc-by-nc": "CC-BY-NC-4.0",
    }
)


@dataclass
class FrontmatterResult:
    data: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    body_start_line: int = 1
    status: str = "ok"  # ok | missing | incomplete | invalid
    reason: str | None = None
    parser_used: str = "stdlib_subset"


def _check_depth_iterative(obj: Any, max_depth: int) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(node, dict):
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return True


def parse_json_bounded(text: str, limits: Limits) -> tuple[Any | None, str | None]:
    duplicate_keys: list[str] = []

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                duplicate_keys.append(k)
            out[k] = v
        return out

    try:
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None, "json_parse_failed"
    if duplicate_keys:
        return None, "json_duplicate_keys"
    if not _check_depth_iterative(obj, limits.max_parse_depth):
        return None, "json_max_depth_exceeded"
    return obj, None


def parse_toml_bounded(text: str, limits: Limits) -> tuple[dict[str, Any] | None, str | None]:
    try:
        obj = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return None, "toml_parse_failed"
    if not _check_depth_iterative(obj, limits.max_parse_depth):
        return None, "toml_max_depth_exceeded"
    return obj, None


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        return val[1:-1]
    return val


def _parse_yaml_subset(raw_yaml: str) -> tuple[dict[str, Any] | None, str | None]:
    data: dict[str, Any] = {}
    lines = raw_yaml.split("\n")
    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if raw_line.startswith((" ", "\t")):
            return None, "yaml_nested_structure_requires_ruamel"
        if stripped in {"---", "..."}:
            return None, "yaml_multidoc_unsupported"
        match = _YAML_KEY_RE.match(stripped)
        if not match:
            return None, "yaml_syntax_requires_ruamel"
        key, val = match.group(1), match.group(2).strip()
        if key in data:
            return None, "yaml_duplicate_key"
        unquoted_check = "" if (len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}) else val
        if _YAML_UNSUPPORTED_RE.search(unquoted_check):
            return None, "yaml_anchor_alias_or_tag_rejected"
        if not val or val[0] in "[{>|!&*" or "#" in val or ":" in val or "\\" in val or val[0] in "'\"":
            return None, "unsupported_yaml_subset"
        data[key] = val
        idx += 1
    return data, None


def parse_skill_frontmatter(text: str, limits: Limits) -> FrontmatterResult:
    if not text.startswith("---\n"):
        return FrontmatterResult(body=text, body_start_line=1, status="missing")
    match = re.search(r"(?m)^---$" , text[4:])
    end_marker = (4 + match.start() - 1) if match else -1
    if end_marker == -1:
        return FrontmatterResult(body=text, body_start_line=1, status="invalid", reason="unterminated_frontmatter")
    raw_yaml = text[4:end_marker]
    if len(raw_yaml.encode("utf-8")) > limits.max_frontmatter_bytes:
        return FrontmatterResult(body="", body_start_line=1, status="incomplete", reason="frontmatter_too_large")
    after = end_marker + 4
    if after < len(text) and text[after] == "\n":
        after += 1
    body = text[after:]
    body_start_line = text[:after].count("\n") + 1

    if HAS_RUAMEL_YAML:
        if re.search(r"(?m)^\s*[A-Za-z0-9_-]+\s*:\s*(?:&[A-Za-z0-9_-]+|\*[A-Za-z0-9_-]+|!!?)", raw_yaml):
            return FrontmatterResult(body=body, body_start_line=body_start_line, status="incomplete", reason="yaml_anchor_alias_or_tag_rejected", parser_used="ruamel.yaml")
        try:
            yaml_loader = YAML(typ="safe", pure=True)
            yaml_loader.allow_duplicate_keys = False
            parsed = yaml_loader.load(raw_yaml)
        except Exception:
            return FrontmatterResult(body=body, body_start_line=body_start_line, status="invalid", reason="yaml_parse_failed", parser_used="ruamel.yaml")
        if parsed is None:
            parsed = {}
        if not isinstance(parsed, dict) or not _check_depth_iterative(parsed, limits.max_parse_depth):
            return FrontmatterResult(body=body, body_start_line=body_start_line, status="invalid", reason="yaml_invalid_root_or_depth", parser_used="ruamel.yaml")
        return FrontmatterResult(parsed, body, body_start_line, "ok", None, "ruamel.yaml")

    parsed_sub, err = _parse_yaml_subset(raw_yaml)
    if err is not None or parsed_sub is None:
        return FrontmatterResult(body=body, body_start_line=body_start_line, status="incomplete", reason=err, parser_used="stdlib_subset")
    return FrontmatterResult(parsed_sub, body, body_start_line, "ok", None, "stdlib_subset")


def validate_skill_frontmatter(data: dict[str, Any], parent_dir_name: str | None) -> list[str]:
    issues: list[str] = []
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        issues.append("missing_name")
    else:
        if "--" in name or not _SKILL_NAME_RE.match(name):
            issues.append("invalid_name_format")
        elif parent_dir_name and parent_dir_name != "." and name != parent_dir_name:
            issues.append("name_directory_mismatch")
    desc = data.get("description")
    if not isinstance(desc, str) or not desc.strip():
        issues.append("missing_description")
    elif len(desc) > 1024:
        issues.append("description_exceeds_1024_chars")
    compat = data.get("compatibility")
    if compat is not None and (not isinstance(compat, str) or len(compat) > 500):
        issues.append("invalid_compatibility_field")
    return issues


def extract_markdown_segments(body: str, start_line: int) -> dict[str, list[tuple[int, str]]]:
    comments: list[tuple[int, str]] = []
    for match in _HTML_COMMENT_RE.finditer(body):
        line_no = start_line + body[: match.start()].count("\n")
        comments.append((line_no, match.group(1)))

    lines = body.split("\n")
    in_fence = False
    fence_lang = ""
    prose: list[tuple[int, str]] = []
    exec_fences: list[tuple[int, str]] = []
    other_fences: list[tuple[int, str]] = []
    exec_langs = {"bash", "sh", "shell", "zsh", "powershell", "ps1", "pwsh", "cmd", "bat", "python", "py", "js", "javascript", "ts", "typescript"}

    for offset, line in enumerate(lines):
        line_no = start_line + offset
        fm = _FENCE_RE.match(line)
        if fm:
            if not in_fence:
                in_fence = True
                fence_lang = fm.group(1).lower()
            else:
                in_fence = False
                fence_lang = ""
            continue
        if in_fence:
            if fence_lang in exec_langs:
                exec_fences.append((line_no, line))
            else:
                other_fences.append((line_no, line))
        else:
            prose.append((line_no, line))
    return {"comments": comments, "prose": prose, "exec_fences": exec_fences, "other_fences": other_fences}


def classify_license_id(token: str) -> str:
    norm = _KNOWN_LICENSE_CANON.get(token.strip().lower(), token.strip())
    if norm in _PERMISSIVE_IDS:
        return "permissive"
    if norm in _WEAK_COPYLEFT_IDS:
        return "weak_copyleft"
    if norm in _STRONG_COPYLEFT_IDS:
        return "strong_copyleft"
    if norm in _NONCOMMERCIAL_IDS:
        return "noncommercial"
    if norm in _RESTRICTED_IDS:
        return "source_available_restricted"
    return "unknown"


def parse_spdx_expression(expr: str) -> tuple[list[str], str | None]:
    raw = expr.strip()
    if not raw:
        return [], "empty_license_expression"
    if _SPDX_LICENSING is not None:
        try:
            parsed = _SPDX_LICENSING.parse(raw, validate=True)
            keys = sorted({str(k) for k in _SPDX_LICENSING.license_keys(parsed)})
            return keys, None
        except Exception:
            return [], "invalid_spdx_expression"
    if any(ch in raw for ch in ("(", ")")) or re.search(r"\b(?:AND|OR|WITH)\b", raw):
        tokens = [t.strip() for t in re.split(r"\b(?:AND|OR|WITH)\b|[()]", raw) if t.strip()]
        canon = [_KNOWN_LICENSE_CANON.get(t.lower(), t) for t in tokens]
        return sorted(set(canon)), "complex_spdx_requires_license_expression"
    return [_KNOWN_LICENSE_CANON.get(raw.lower(), raw)], None


def detect_license_from_text(text: str) -> list[str]:
    lower = text.lower()
    detected: list[str] = []
    if "gnu affero general public license" in lower:
        detected.append("AGPL-3.0-only")
    elif "gnu lesser general public license" in lower:
        detected.append("LGPL-3.0-only" if "version 3" in lower else "LGPL-2.1-only")
    elif "gnu general public license" in lower:
        detected.append("GPL-3.0-only" if "version 3" in lower else "GPL-2.0-only")
    if "apache license" in lower and "version 2.0" in lower:
        detected.append("Apache-2.0")
    if "permission is hereby granted, free of charge" in lower and "mit license" in lower:
        detected.append("MIT")
    if "mozilla public license" in lower and "2.0" in lower:
        detected.append("MPL-2.0")
    if "noncommercial" in lower and "creative commons" in lower:
        detected.append("CC-BY-NC-4.0")
    elif "polyform noncommercial" in lower:
        detected.append("PolyForm-Noncommercial-1.0.0")
    if "business source license" in lower:
        detected.append("BSL-1.1")
    if "server side public license" in lower:
        detected.append("SSPL-1.0")
    if "sustainable use license" in lower:
        detected.append("Sustainable-Use-License")
    if "all rights reserved" in lower and not detected:
        detected.append("All-Rights-Reserved")
    return sorted(set(detected))


def inspect_python_ast(text: str, limits: Limits) -> tuple[dict[str, Any] | None, str | None]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None, "python_ast_parse_failed"

    info: dict[str, Any] = {
        "imports": [],
        "shell_calls": [],
        "eval_calls": [],
        "unsafe_deserialize": [],
        "decoder_calls": [],
        "write_calls": [],
        "env_access": [],
        "string_literals": [],
    }
    count = 0
    for node in ast.walk(tree):
        count += 1
        if count > limits.max_ast_nodes:
            return info, "python_ast_node_limit_exceeded"
        if isinstance(node, ast.Import):
            for alias in node.names:
                info["imports"].append((node.lineno, node.col_offset + 1, alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            info["imports"].append((node.lineno, node.col_offset + 1, node.module))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value:
                info["string_literals"].append((node.lineno, node.col_offset + 1, node.value))
        elif isinstance(node, ast.Attribute):
            full = f"{node.value.id}.{node.attr}" if isinstance(node.value, ast.Name) else node.attr
            if full in {"os.environ", "os.getenv"}:
                info["env_access"].append((node.lineno, node.col_offset + 1, full))
        elif isinstance(node, ast.Call):
            name = ""
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                name = f"{parent}.{node.func.attr}" if parent else node.func.attr

            if name in {"eval", "exec", "compile"}:
                if name in {"eval", "exec"}:
                    info["eval_calls"].append((node.lineno, node.col_offset + 1, name))
            elif name in {"os.system", "os.popen"}:
                info["shell_calls"].append((node.lineno, node.col_offset + 1, name))
            elif name.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        info["shell_calls"].append((node.lineno, node.col_offset + 1, f"{name}(shell=True)"))
            elif name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
                info["unsafe_deserialize"].append((node.lineno, node.col_offset + 1, name))
            elif name == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader"
                    and (
                        (isinstance(kw.value, ast.Name) and "Safe" in kw.value.id)
                        or (isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr)
                    )
                    for kw in node.keywords
                )
                if not has_safe:
                    info["unsafe_deserialize"].append((node.lineno, node.col_offset + 1, "yaml.load"))
            elif name in {"base64.b64decode", "codecs.decode"}:
                info["decoder_calls"].append((node.lineno, node.col_offset + 1, name))
            elif name in {"open", "os.remove", "os.unlink", "shutil.rmtree"} or name.endswith((".write_text", ".write_bytes")):
                if name == "open":
                    mode_arg = node.args[1] if len(node.args) >= 2 else None
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_arg = kw.value
                    if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
                        if any(ch in mode_arg.value for ch in ("w", "a", "x", "+")):
                            info["write_calls"].append((node.lineno, node.col_offset + 1, f"open(mode={mode_arg.value})"))
                else:
                    info["write_calls"].append((node.lineno, node.col_offset + 1, name))
            if name in {"os.getenv"}:
                info["env_access"].append((node.lineno, node.col_offset + 1, name))
    return info, None

