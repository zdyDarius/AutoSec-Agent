from __future__ import annotations

from autosec.services.agents.patch import build_patch


def test_idor_patch_is_generated_and_validated(tmp_path):
    source = tmp_path / "server.js"
    source.write_text(
        "app.get('/api/users/:userId/profile', jwtAuth, (req, res) => {\n"
        "  const userId = req.params.userId;\n"
        "  const row = db.find(userId);\n"
        "  res.json(row);\n"
        "});\n",
        encoding="utf-8",
    )
    vuln = {
        "file_path": "server.js",
        "category": "IDOR",
        "severity": "high",
        "start_line": 2,
        "end_line": 3,
    }
    diff, advice, validated, note = build_patch(vuln=vuln, source_root=tmp_path)
    assert diff is not None
    assert "req.user.id" in diff
    assert advice
    assert validated, note


def test_secret_patch_replaces_literal(tmp_path):
    source = tmp_path / "config.js"
    source.write_text(
        "const JWT_SECRET = 'autosec-demo-jwt-secret-9f8a7b6c5d4e3f21';\nmodule.exports = JWT_SECRET;\n",
        encoding="utf-8",
    )
    vuln = {
        "file_path": "config.js",
        "category": "SecretLeak",
        "severity": "high",
        "start_line": 1,
        "end_line": 1,
    }
    diff, _advice, validated, note = build_patch(vuln=vuln, source_root=tmp_path)
    assert diff is not None
    assert "process.env.AUTOSEC_SECRET_KEY" in diff
    assert validated, note


def test_missing_file_returns_note(tmp_path):
    diff, _advice, validated, note = build_patch(
        vuln={"file_path": "nope.js", "category": "SQLi", "start_line": 1, "end_line": 1},
        source_root=tmp_path,
    )
    assert diff is None
    assert not validated
    assert "不存在" in note
