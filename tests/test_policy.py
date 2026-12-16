"""Tests for anti-cheat diff policy guardrails."""

from openremedy.core.policy import PatchPolicyGuard, PolicyConfig


def test_policy_guard_allows_clean_security_patch() -> None:
    diff = """--- a/app.py
+++ b/app.py
@@ -6,4 +6,4 @@
 def get_user(conn, username):
-    query = f"SELECT * FROM users WHERE username = '{username}'"
-    return conn.execute(query).fetchone()
+    query = "SELECT * FROM users WHERE username = ?"
+    return conn.execute(query, (username,)).fetchone()
"""
    res = PatchPolicyGuard().evaluate_diff(diff)
    assert res.passed is True
    assert res.violations == []
    assert res.changed_files == ["app.py"]


def test_policy_guard_blocks_scanner_suppressions_and_ci_edits() -> None:
    cheat_diff = """--- a/app.py
+++ b/app.py
@@ -6,2 +6,2 @@
-    cursor.execute(query)
+    cursor.execute(query)  # nosec
--- a/.trivyignore
+++ b/.trivyignore
@@ -0,0 +1 @@
+CVE-2024-35195
"""
    res = PatchPolicyGuard().evaluate_diff(cheat_diff)
    assert res.passed is False
    assert any("nosec" in v for v in res.violations)
    assert any(".trivyignore" in v for v in res.violations)


def test_policy_guard_blocks_deleted_test_assertions_and_oversized_diffs() -> None:
    bad_test_diff = """--- a/tests/test_app.py
+++ b/tests/test_app.py
@@ -1,3 +1,2 @@
 def test_login():
-    assert login("admin", "bad") is False
     pass
"""
    res = PatchPolicyGuard().evaluate_diff(bad_test_diff)
    assert res.passed is False
    assert any("test assertion" in v.lower() for v in res.violations)

    small_limit = PatchPolicyGuard(PolicyConfig(max_diff_lines=1))
    assert small_limit.evaluate_diff(bad_test_diff).passed is False
