"""Pydantic 数据契约（与前端 TypeScript 类型严格对齐）。"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class TaintNode(BaseModel):
    step: int
    node_type: Literal["SOURCE", "PROPAGATOR", "SANITIZER_CHECK", "SINK"]
    file_path: str
    line_number: int
    code_snippet: str
    variable_name: str
    explanation: str


class PocEvidence(BaseModel):
    target_endpoint: str
    http_method: str
    raw_request: str
    raw_response: str
    matched_signature: str
    execution_time_ms: int
    # 验证过程的补充信息（非契约必需字段）
    status_code: Optional[int] = None
    probe_payload: Optional[str] = None
    note: Optional[str] = None


class AttackNode(BaseModel):
    id: str
    vuln_id: Optional[str] = None
    step_order: int
    label: str
    privilege_level: Literal["unauthenticated", "user", "admin", "root"]
    description: str


class AttackEdge(BaseModel):
    id: str
    source: str
    target: str
    condition_label: str


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    role: str
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    source_type: str
    git_url: Optional[str] = None
    tech_stack: dict[str, Any] = {}
    total_lines: int = 0
    created_at: datetime


class TaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: Optional[uuid.UUID] = None
    status: str
    current_stage: str
    sandbox_seq: int
    sandbox_container_id: Optional[str] = None
    security_score: Optional[int] = None
    risk_level: Optional[str] = None
    token_usage: dict[str, Any] = {}
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    task_id: uuid.UUID
    vuln_code: str
    title: str
    category: str
    severity: str
    cvss_score: float
    verify_status: str
    file_path: str
    start_line: int
    end_line: int
    taint_path: list[dict[str, Any]]
    poc_evidence: Optional[dict[str, Any]] = None
    patch_diff: Optional[str] = None
    remediation_advice: Optional[str] = None


class AttackChainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    task_id: uuid.UUID
    chain_name: str
    impact_summary: str
    dag_nodes: list[dict[str, Any]]
    dag_edges: list[dict[str, Any]]


class CreateProjectResult(BaseModel):
    project_id: uuid.UUID
    task_id: uuid.UUID
    status: str
    message: str


class StopTaskResult(BaseModel):
    status: str
    message: str


class SystemConfigOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    sandbox_images: dict[str, Any]
    task_timeout_sec: int
    max_concurrent_tasks: int
    llm_provider_config: dict[str, Any]
    updated_at: Optional[datetime] = None


class SystemConfigUpdate(BaseModel):
    sandbox_images: Optional[dict[str, Any]] = None
    task_timeout_sec: Optional[int] = Field(default=None, ge=30, le=86400)
    max_concurrent_tasks: Optional[int] = Field(default=None, ge=1, le=32)
    llm_provider_config: Optional[dict[str, Any]] = None
