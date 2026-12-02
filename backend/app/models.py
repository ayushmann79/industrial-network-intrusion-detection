
from sqlalchemy import String, Integer, DateTime, Text, Boolean, func
from sqlalchemy.orm import Mapped, mapped_column
from .database import Base
class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    mac: Mapped[str|None] = mapped_column(String(32), nullable=True)
    trusted: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[DateTime] = mapped_column(DateTime, server_default=func.now())
    last_seen: Mapped[DateTime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())
class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[DateTime] = mapped_column(DateTime, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    destination_ip: Mapped[str|None] = mapped_column(String(64), nullable=True)
    source_port: Mapped[int|None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int|None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), default="OTHER")
    details: Mapped[str] = mapped_column(Text, default="{}")
class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[DateTime] = mapped_column(DateTime, index=True)
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    event_type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    source_ip: Mapped[str] = mapped_column(String(64))
    destination_ip: Mapped[str|None] = mapped_column(String(64), nullable=True)
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="OPEN")
    details: Mapped[str] = mapped_column(Text, default="{}")
