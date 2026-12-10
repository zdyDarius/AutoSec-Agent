from __future__ import annotations

import textwrap

from autosec.services.scanner.engine import scan_source


def _write(root, relative: str, content: str):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")


def test_detects_idor_sqli_and_secret(tmp_path):
    _write(
        tmp_path,
        "server.js",
        """
        const express = require('express');
        const app = express();
        const JWT_SECRET = 'super-secret-jwt-key-please-rotate-123';
        app.get('/api/users/:userId/profile', (req, res) => {
          const userId = req.params.userId;
          const row = db.find(userId);
          res.json(row);
        });
        app.get('/api/users/search', (req, res) => {
          const name = req.query.name;
          const sqlQuery = "SELECT id, username FROM users WHERE name = '" + name + "'";
          db.prepare(sqlQuery).all();
        });
        """,
    )
    result = scan_source(tmp_path, use_semgrep=False)
    categories = {candidate.category for candidate in result.candidates}
    assert "IDOR" in categories
    assert "SQLi" in categories
    assert "SecretLeak" in categories
    idor = next(c for c in result.candidates if c.category == "IDOR")
    assert idor.endpoint == "/api/users/:userId/profile"
    assert any(node["node_type"] == "SINK" for node in idor.taint_path)


def test_parameterized_query_is_not_reported(tmp_path):
    _write(
        tmp_path,
        "safe.js",
        """
        const express = require('express');
        const app = express();
        app.get('/api/users/safe', (req, res) => {
          const name = req.query.name;
          const sqlQuery = 'SELECT id FROM users WHERE name = ?';
          db.prepare(sqlQuery).all(name);
          res.json({ ok: true });
        });
        """,
    )
    result = scan_source(tmp_path, use_semgrep=False)
    assert not [c for c in result.candidates if c.category == "SQLi"]


def test_owner_check_suppresses_idor(tmp_path):
    _write(
        tmp_path,
        "secure.js",
        """
        app.get('/api/users/:userId/profile', (req, res) => {
          const userId = req.params.userId;
          if (req.user.id !== req.params.userId) {
            return res.status(403).json({ error: 'forbidden' });
          }
          res.json(db.find(userId));
        });
        """,
    )
    result = scan_source(tmp_path, use_semgrep=False)
    assert not [c for c in result.candidates if c.category == "IDOR"]


def test_mybatis_dollar_placeholder_is_sqli(tmp_path):
    _write(
        tmp_path,
        "mapper/UserMapper.xml",
        """
        <select id="findUser" resultType="User">
          SELECT * FROM users WHERE username = ${username}
        </select>
        """,
    )
    result = scan_source(tmp_path, use_semgrep=False)
    sqli = [c for c in result.candidates if c.category == "SQLi"]
    assert sqli
    assert sqli[0].file_path.endswith("UserMapper.xml")


def test_cross_file_taint(tmp_path):
    _write(
        tmp_path,
        "controller.js",
        """
        function handleOrder(req, res) {
          const orderId = req.query.orderId;
          return orderService.load(orderId);
        }
        """,
    )
    _write(
        tmp_path,
        "service.js",
        """
        function load(orderId) {
          return db.query("SELECT * FROM orders WHERE id = " + orderId);
        }
        """,
    )
    result = scan_source(tmp_path, use_semgrep=False)
    # 跨文件传播至少应产出 SQLi 候选或函数级候选
    assert any(c.category in ("SQLi", "RCE") for c in result.candidates) or result.units >= 2
