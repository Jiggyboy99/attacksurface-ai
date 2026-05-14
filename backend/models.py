from sqlalchemy import Column, String, Integer, DateTime, Text, Float, ForeignKey
from sqlalchemy.orm import DeclarativeBase
from datetime import datetime
import uuid


class Base(DeclarativeBase):
    """SQLAlchemy 2.0 declarative base."""
    pass


class Scan(Base):
    """Top-level scan record tied to a single target domain."""
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    domain = Column(String, nullable=False)
    status = Column(String, default="pending")
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    risk_score = Column(Float, nullable=True)
    executive_summary = Column(Text, nullable=True)


class Asset(Base):
    """A discovered host/service associated with a scan."""
    __tablename__ = "assets"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)
    hostname = Column(String, nullable=False)
    ip_address = Column(String, nullable=True)
    port = Column(Integer, nullable=True)
    service = Column(String, nullable=True)
    technology = Column(String, nullable=True)
    severity = Column(String, default="unknown")


class Vulnerability(Base):
    """A vulnerability finding linked to an asset and scan."""
    __tablename__ = "vulnerabilities"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    asset_id = Column(String, ForeignKey("assets.id"), nullable=False)
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    endpoint = Column(String, nullable=True)
    description = Column(Text, nullable=True)
    ai_summary = Column(Text, nullable=True)
    raw_output = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
