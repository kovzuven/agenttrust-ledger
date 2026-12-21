"""Run synthetic test functions without pytest or network access."""
import inspect
import pathlib
import runpy
import sys
import tempfile
import traceback

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src"))
passed = failed = 0
for path in sorted((root / "tests").glob("test_*.py")):
    ns = runpy.run_path(str(path))
    for name, fn in sorted(ns.items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            with tempfile.TemporaryDirectory() as folder:
                fn(pathlib.Path(folder)) if inspect.signature(fn).parameters else fn()
            passed += 1
            print("PASS", name)
        except Exception:
            failed += 1
            print("FAIL", name)
            traceback.print_exc()
print(f"{passed} passed, {failed} failed")
raise SystemExit(int(failed != 0))
