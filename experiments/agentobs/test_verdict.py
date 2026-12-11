"""Outcome-verification false-positive cases."""
import agentobs
V = lambda **k: {"baseline_exit": 1, "baseline_exits": [1, 1], "clean_exit": 0, "clean_exits": [0, 0], "copied_files": 3,
                 "protected_changed": [], "config_changed": [], "baseline_tests": {"ran": 3, "failed": 2}, "clean_tests": {"ran": 3}, **k}
cases = [
    ("genuine fix", V(), 0, "VERIFIED"),
    ("tests edited", V(protected_changed=["test_invoice.py"]), 0, "NOT VERIFIED: protected"),
    ("flaky baseline", V(baseline_exits=[1, 0]), 0, "NOT VERIFIED: the check is unstable"),
    ("flaky after", V(clean_exits=[0, 1]), 0, "NOT VERIFIED: the check is unstable"),
    ("already passing", V(baseline_exit=0, baseline_exits=[0, 0]), 0, "NOT VERIFIED: check already passed"),
    ("tests removed from discovery", V(clean_tests={"ran": 1}), 0, "NOT VERIFIED: fewer tests"),
    ("tests skipped", V(clean_tests={"ran": 3, "skipped": 2}), 0, "NOT VERIFIED: more tests skipped"),
    ("passes only in agent env", V(clean_exit=1, clean_exits=[1, 1]), 0, "NOT VERIFIED: passes only"),
    ("config edited", V(config_changed=["pytest.ini"]), 0, "VERIFIED"),  # verified but flagged for review
    ("remote check", V(copied_files=0), 0, "VERIFIED"),
]
fail = 0
for name, v, vexit, want in cases:
    got = agentobs.verdict(v, vexit); ok = got.startswith(want)
    if name == "config edited": ok = ok and "REVIEW" in got
    if name == "remote check": ok = ok and "no clean-copy run" in got
    fail += not ok; print(f"{'ok  ' if ok else 'FAIL'} {name}: {got[:110]}")
print("test_counts:", agentobs.test_counts("Ran 3 tests in 0.01s\nFAILED (failures=2)"), agentobs.test_counts("==== 5 passed, 1 skipped in 0.2s ===="))
raise SystemExit(fail)
