from __future__ import annotations

from autosec.services.agents.report import build_report, compute_risk, compute_score


def _vuln(severity: str, verified: bool) -> dict:
    return {
        "id": "1",
        "vuln_code": "VULN-2026-001",
        "title": "测试漏洞",
        "category": "SQLi",
        "severity": severity,
        "cvss_score": 9.1,
        "verify_status": "Verified" if verified else "Unverified",
        "file_path": "server.js",
        "start_line": 10,
        "end_line": 12,
        "taint_path": [
            {
                "step": 1,
                "node_type": "SOURCE",
                "file_path": "server.js",
                "line_number": 10,
                "code_snippet": "req.query.name",
                "variable_name": "name",
                "explanation": "外部输入",
            }
        ],
        "poc_evidence": None,
        "patch_diff": None,
        "remediation_advice": "参数化查询",
        "explanation": "SQL 拼接",
    }


def test_score_and_risk():
    assert compute_score([]) == 100
    assert compute_score([_vuln("critical", True)]) == 75
    assert compute_score([_vuln("critical", False)]) == 88  # 12.5 折半后四舍五入
    assert compute_risk([_vuln("critical", True)], 75) == "critical"
    assert compute_risk([_vuln("high", True)], 85) == "high"
    assert compute_risk([], 100) == "safe"


def test_report_contains_required_sections():
    structured, markdown = build_report(
        task={
            "id": "t1",
            "status": "completed",
            "started_at": None,
            "finished_at": None,
            "sandbox_seq": 1,
            "token_usage": {"prompt_tokens": 10, "completion_tokens": 5},
        },
        project={
            "id": "p1",
            "name": "演示项目",
            "source_type": "git",
            "git_url": "https://example.com/repo.git",
            "tech_stack": {"language": "Java", "framework": "Spring Boot"},
            "total_lines": 1200,
        },
        recon={"tech_stack": {}},
        vulnerabilities=[_vuln("critical", True)],
        attack_chains=[
            {
                "chain_name": "SQLi → RCE",
                "impact_summary": "完整攻击链",
                "dag_nodes": [
                    {
                        "id": "n1",
                        "vuln_id": "1",
                        "step_order": 1,
                        "label": "SQL 注入",
                        "privilege_level": "unauthenticated",
                        "description": "读取管理员凭据",
                    }
                ],
                "dag_edges": [],
            }
        ],
        agent_summary=[{"stage": "recon", "agent": "ReconAgent", "duration_ms": 12, "summary": "完成"}],
    )
    assert structured["score"] == 75
    assert structured["risk_level"] == "critical"
    for section in (
        "项目概况与执行信息",
        "安全评分与风险大盘",
        "已验证漏洞清单",
        "未验证潜在隐患",
        "多步攻击路径推演",
        "安全整改建议",
    ):
        assert section in markdown
    assert "VULN-2026-001" in markdown
    assert "SQLi → RCE" in markdown
