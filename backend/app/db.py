from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import DateTime, Float, Index, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

ROOT_DIR = Path(__file__).resolve().parents[2]
PUBLIC_DIR = ROOT_DIR / "data" / "public"
C_LIB_PATH = Path(os.getenv("C_LIB_PATH", str(ROOT_DIR / "c_lib" / "libcalllog.so")))
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{ROOT_DIR / 'data' / 'telecomops.db'}")
AGENT_DATABASE_URL = os.getenv("AGENT_DATABASE_URL", f"sqlite:///{ROOT_DIR / 'data' / 'devsecops.db'}")

for _url in (DATABASE_URL, AGENT_DATABASE_URL):
    if _url.startswith("sqlite:///"):
        Path(_url.replace("sqlite:///", "", 1)).parent.mkdir(parents=True, exist_ok=True)

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
    future=True,
)
agent_engine = create_engine(
    AGENT_DATABASE_URL,
    connect_args={"check_same_thread": False} if AGENT_DATABASE_URL.startswith("sqlite") else {},
    future=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
AgentSessionLocal = sessionmaker(bind=agent_engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    pass


class AgentBase(DeclarativeBase):
    pass


class CallSourceFile(Base):
    """Tracks ingested CDR CSV paths so the C99 library analyzes them directly at native speed."""

    __tablename__ = "call_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    filename: Mapped[str] = mapped_column(String(255))
    file_path: Mapped[str] = mapped_column(String(512), unique=True)
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class NetworkKpi(Base):
    __tablename__ = "network_kpis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    step_index: Mapped[int] = mapped_column(Integer, default=0)
    node_id: Mapped[str] = mapped_column(String(64), index=True)
    kpi_name: Mapped[str] = mapped_column(String(64), index=True)
    kpi_value: Mapped[float] = mapped_column(Float)

    __table_args__ = (Index("ix_kpi_node_name_ts", "node_id", "kpi_name", "timestamp", unique=True),)


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    module: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    ai_provider: Mapped[str] = mapped_column(String(64))
    summary: Mapped[str] = mapped_column(Text)
    markdown: Mapped[str] = mapped_column(Text)
    payload_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AgentAction(AgentBase):
    """Stores Autonomous DevSecOps audit findings and patch proposals in an isolated DB."""

    __tablename__ = "agent_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_report_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    trigger_type: Mapped[str] = mapped_column(String(32))  # posture_scan | incident_rca | network_anomaly
    target_node: Mapped[str] = mapped_column(String(64), default="platform")
    action_type: Mapped[str] = mapped_column(String(48))  # secret_hygiene | config_hardening | dep_audit | route_quarantine | collector_restart
    title: Mapped[str] = mapped_column(String(255))
    rationale: Mapped[str] = mapped_column(Text)
    proposed_command: Mapped[str] = mapped_column(Text)
    risk_level: Mapped[str] = mapped_column(String(16))  # LOW | MEDIUM | HIGH | CRITICAL
    status: Mapped[str] = mapped_column(String(24), default="pending_approval", index=True)  # pending_approval | executed | dismissed
    output_log: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    AgentBase.metadata.create_all(bind=agent_engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_agent_db():
    db = AgentSessionLocal()
    try:
        yield db
    finally:
        db.close()
