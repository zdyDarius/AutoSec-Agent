#!/usr/bin/env python3
"""端到端演示脚本：登录 → 上传靶场源码 → 轮询任务 → 输出结果。

用法（后端已启动）：
    backend/.venv/bin/python scripts/run_demo.py \
        --project-dir benchmarks/vuln-user-node \
        --base-url http://127.0.0.1:8000

依赖 Node.js >=22（靶场使用内置 node:sqlite）与可用的 npm 网络。
"""

from __future__ import annotations

import argparse
import io
import sys
import time
import zipfile
from pathlib import Path

import httpx

# 保留 node_modules：远程 Docker 沙箱默认断网，依赖必须随源码一起同步。
IGNORE = {".git", "target", "dist", "__pycache__", ".venv"}


def build_zip(root: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in IGNORE for part in path.parts):
                continue
            archive.write(path, path.relative_to(root).as_posix())
    return buffer.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--project-dir", default="benchmarks/vuln-user-node")
    parser.add_argument("--username", default="engineer")
    parser.add_argument("--password", default="engineer123")
    parser.add_argument("--name", default="vuln-user-node 演示评估")
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()

    root = Path(args.project_dir).resolve()
    if not root.is_dir():
        print(f"项目目录不存在: {root}", file=sys.stderr)
        return 2

    with httpx.Client(base_url=args.base_url, timeout=60) as client:
        login = client.post(
            "/api/v1/auth/login",
            json={"username": args.username, "password": args.password},
        )
        login.raise_for_status()
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        print(f"✓ 登录成功: {args.username}")

        archive = build_zip(root)
        response = client.post(
            "/api/v1/projects",
            headers=headers,
            data={"name": args.name, "source_type": "archive"},
            files={"file": (f"{root.name}.zip", archive, "application/zip")},
        )
        response.raise_for_status()
        payload = response.json()
        task_id = payload["task_id"]
        print(f"✓ 项目已建档: {payload['project_id']}")
        print(f"✓ 评估任务: {task_id}")

        deadline = time.time() + args.timeout
        last_stage = None
        while time.time() < deadline:
            detail = client.get(f"/api/v1/tasks/{task_id}", headers=headers).json()
            task = detail["task"]
            stage = task["current_stage"]
            if stage != last_stage:
                last_stage = stage
                print(f"  · 阶段推进: {stage} ({task['status']})")
            if task["status"] in ("completed", "failed", "stopped"):
                break
            time.sleep(2)
        else:
            print("评估超时", file=sys.stderr)
            return 1

        vulns = client.get(f"/api/v1/tasks/{task_id}/vulnerabilities", headers=headers).json()
        chains = client.get(f"/api/v1/tasks/{task_id}/attack-chains", headers=headers).json()
        report = client.get(f"/api/v1/tasks/{task_id}/report", headers=headers).json()
        print()
        print("=" * 72)
        print(f"状态: {task['status']}  评分: {task.get('security_score')}  风险: {task.get('risk_level')}")
        print(f"漏洞: {len(vulns)}  已验证: {sum(1 for v in vulns if v['verify_status'] == 'Verified')}  攻击链: {len(chains)}")
        print("-" * 72)
        for vuln in vulns:
            print(
                f"{vuln['vuln_code']:>14}  {vuln['verify_status']:<10} {vuln['severity']:<8} "
                f"{vuln['category']:<14} {vuln['file_path']}:{vuln['start_line']}"
            )
        for chain in chains:
            print(f"  ↳ 攻击链: {chain['chain_name']}")
        print("-" * 72)
        print("报告摘要:")
        print("\n".join(report["markdown"].splitlines()[:14]))
        print("=" * 72)
        print(f"工作台: {args.base_url}/tasks/{task_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
