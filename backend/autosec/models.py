"""SQLAlchemy ORM 模型：与《技术开发文档》2.1 的 DDL 一一对应。

JSON 字段在 PostgreSQL 上使用 JSONB，在本地 SQLite 开发模式下使用 JSON。
生产库仍以 `sql/init.sql` 的 DDL 为准，SQLAlchemy 只负责 ORM 映射。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JSONType = JSON().with_variant(JSONB(), "postgresql")
# SQLite 只有声明为 INTEGER PRIMARY KEY 才是 rowid 别名；BIGSERIAL 语义在 PG 上保留。
BigIntPK = BigInteger().with_variant(Integer, "sqlite")


class Base(DeclarativeBase):
    pass


def new_uuid() -> uuid.UUID:
    return uuid.uuid4()


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    __table_args__ = (
        CheckConstraint(
            "role IN ('security_engineer', 'developer', 'admin')", name="ck_users_role"
        ),
    )


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_type: Mapped[str] = mapped_column(String(16), nullable=False)
    git_url: Mapped[Optional[str]] = mapped_column(String(512))
    workspace_path: Mapped[str] = mapped_column(String(512), nullable=False)
    tech_stack: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    total_lines: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    tasks: Mapped[list["AssessmentTask"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint(
            "source_type IN ('git', 'archive')", name="ck_projects_source_type"
        ),
    )


class AssessmentTask(Base):
    __tablename__ = "assessment_tasks"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    # 沙箱租户键：传 app/sandbox 的 user_id 必须是整数
    sandbox_seq: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    project_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE")
    )
    status: Mapped[str] = mapped_column(String(32), default="created", nullable=False)
    current_stage: Mapped[str] = mapped_column(String(32), default="recon", nullable=False)
    sandbox_container_id: Mapped[Optional[str]] = mapped_column(String(128))
    security_score: Mapped[Optional[int]] = mapped_column(Integer)
    risk_level: Mapped[Optional[str]] = mapped_column(String(16))
    token_usage: Mapped[dict[str, Any]] = mapped_column(
        JSONType, default=lambda: {"prompt_tokens": 0, "completion_tokens": 0}
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    project: Mapped[Optional[Project]] = relationship(back_populates="tasks")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="task", cascade="all, delete-orphan"
    )
    attack_chains: Mapped[list["AttackChain"]] = relationship(
        back_populates="task", cascade="all, delete-orphan"
    )
    logs: Mapped[list["TaskLog"]] = relationship(
        back_populates="task", cascade="all, delete-orphan"
    )
    archives: Mapped[list["ProjectArchive"]] = relationship(
        back_populates="task", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('created', 'running', 'completed', 'failed', 'stopped')",
            name="ck_tasks_status",
        ),
        CheckConstraint(
            "current_stage IN ('recon', 'code_audit', 'poc_verify', 'exploit_chain', 'report_gen')",
            name="ck_tasks_stage",
        ),
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("assessment_tasks.id", ondelete="CASCADE"), nullable=False
    )
    vuln_code: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    cvss_score: Mapped[float] = mapped_column(Numeric(3, 1), nullable=False)
    verify_status: Mapped[str] = mapped_column(String(16), default="Unverified")
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    taint_path: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, nullable=False)
    poc_evidence: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONType)
    patch_diff: Mapped[Optional[str]] = mapped_column(Text)
    remediation_advice: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    task: Mapped[AssessmentTask] = relationship(back_populates="vulnerabilities")

    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low')",
            name="ck_vulns_severity",
        ),
        CheckConstraint(
            "verify_status IN ('Verified', 'Unverified')", name="ck_vulns_verify"
        ),
    )


class AttackChain(Base):
    __tablename__ = "attack_chains"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("assessment_tasks.id", ondelete="CASCADE"), nullable=False
    )
    chain_name: Mapped[str] = mapped_column(String(256), nullable=False)
    impact_summary: Mapped[str] = mapped_column(Text, nullable=False)
    dag_nodes: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, nullable=False)
    dag_edges: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, nullable=False)

    task: Mapped[AssessmentTask] = relationship(back_populates="attack_chains")


class SystemConfig(Base):
    __tablename__ = "system_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sandbox_images: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    task_timeout_sec: Mapped[int] = mapped_column(Integer, default=900)
    max_concurrent_tasks: Mapped[int] = mapped_column(Integer, default=3)
    llm_provider_config: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class ProjectArchive(Base):
    __tablename__ = "project_archives"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=new_uuid)
    project_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE")
    )
    task_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("assessment_tasks.id", ondelete="CASCADE")
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    inline_bytes: Mapped[Optional[bytes]] = mapped_column()
    large_object_oid: Mapped[Optional[int]] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    task: Mapped[Optional[AssessmentTask]] = relationship(back_populates="archives")

    __table_args__ = (
        CheckConstraint(
            "kind IN ('source', 'report', 'patch', 'evidence')", name="ck_archives_kind"
        ),
    )


class TaskLog(Base):
    __tablename__ = "task_logs"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("assessment_tasks.id", ondelete="CASCADE"), nullable=False
    )
    stage: Mapped[str] = mapped_column(String(32), nullable=False)
    agent: Mapped[str] = mapped_column(String(64), nullable=False)
    level: Mapped[str] = mapped_column(String(8), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    metrics: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    task: Mapped[AssessmentTask] = relationship(back_populates="logs")

    __table_args__ = (
        Index("idx_task_logs_task_id_id", "task_id", "id"),
        CheckConstraint(
            "level IN ('DEBUG', 'INFO', 'WARN', 'ERROR')", name="ck_logs_level"
        ),
    )


__all__ = [
    "Base",
    "User",
    "Project",
    "AssessmentTask",
    "Vulnerability",
    "AttackChain",
    "SystemConfig",
    "ProjectArchive",
    "TaskLog",
    "new_uuid",
]
