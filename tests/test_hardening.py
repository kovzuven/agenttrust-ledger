from pathlib import Path
import json
from agenttrust_ledger.cli import main
from agenttrust_ledger.models import Limits, Policy
from agenttrust_ledger.rules import analyze_inventory, verify_report
from agenttrust_ledger.walker import walk_target

def test_output_cannot_overwrite_target(tmp_path):
    source = tmp_path / "file.py"
    source.write_text("print(1)")
    assert main(["scan",str(source),"--output",str(source)]) == 2
    assert source.read_text() == "print(1)"

def test_target_ignore_explicitly_rejected(tmp_path):
    ignore = tmp_path / ".agenttrustignore"
    ignore.write_text("AT-EXEC-002")
    assert main(["scan",str(tmp_path),"--ignore-file",str(ignore)]) == 2

def test_invalid_limits(tmp_path):
    assert main(["scan",str(tmp_path),"--max-file-bytes","999999999"]) == 2

def test_unsupported_binary_incomplete(tmp_path):
    (tmp_path/"payload.dat").write_bytes(b"\x00synthetic")
    r = analyze_inventory(walk_target(tmp_path, Limits()), Limits(), Policy())
    assert r["scan"]["scan_status"] == "incomplete"

def test_bad_report_rejected():
    assert not verify_report({"scan":[]})["integrity_verified"]

def test_malformed_mcp_args_no_crash(tmp_path):
    (tmp_path/"mcp.json").write_text(json.dumps({"mcpServers":{"t":{"command":"demo","args":None}}}))
    r = analyze_inventory(walk_target(tmp_path, Limits()), Limits(), Policy())
    assert r["capabilities"]["inferred"]["shell_exec"]

def test_yaml_complex_is_incomplete(tmp_path):
    (tmp_path/"SKILL.md").write_text("---\nname: demo\ndescription: >\n  multi-line\n---\n")
    r = analyze_inventory(walk_target(tmp_path, Limits()), Limits(), Policy())
    assert r["scan"]["scan_status"] == "incomplete"
