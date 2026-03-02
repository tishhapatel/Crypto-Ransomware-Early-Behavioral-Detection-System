from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean, Text
from datetime import datetime
from app.database import Base
from sqlalchemy import DateTime
from datetime import datetime

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    process_id = Column(Integer)
    process_name = Column(String, index=True)
    risk_score = Column(Float)
    risk_level = Column(String, index=True)
    is_ransomware = Column(Boolean)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    mitre_technique = Column(String, nullable=True)
    status = Column(String, default="OPEN", index=True)
    action = Column(String, default="MONITOR")
    assigned_to = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    device_hostname = Column(String, nullable=True, index=True)
    threat_reputation = Column(Float, nullable=True)
    threat_intel = Column(Text, nullable=True)

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    role = Column(String, default="ANALYST")

class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String, unique=True, index=True)
    ip_address = Column(String)
    os_type = Column(String)
    risk_score = Column(Float, default=0)
    status = Column(String, default="ACTIVE")
    last_seen = Column(DateTime, default=datetime.utcnow)

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    pid = Column(Integer, index=True)
    process_name = Column(String, index=True)
    event_type = Column(String, index=True)
    details = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    hostname = Column(String, nullable=True, index=True)

class RawEvent(Base):
    __tablename__ = "raw_events"
    id = Column(Integer, primary_key=True, index=True)
    payload = Column(Text)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class Prediction(Base):
    __tablename__ = "predictions"
    id = Column(Integer, primary_key=True, index=True)
    pid = Column(Integer, index=True)
    process_name = Column(String, index=True)
    behavioral_score = Column(Float)
    static_score = Column(Float)
    fused_score = Column(Float)
    decision = Column(String, index=True)
    model_version = Column(String, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, index=True, nullable=True)
    pid = Column(Integer, index=True, nullable=True)
    process_name = Column(String, index=True, nullable=True)
    severity = Column(String, index=True)
    snapshot = Column(Text, nullable=True)
    status = Column(String, default="OPEN", index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class ResponseAction(Base):
    __tablename__ = "responses"
    id = Column(Integer, primary_key=True, index=True)
    pid = Column(Integer, index=True, nullable=True)
    action = Column(String, index=True)
    result = Column(String)
    error = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class DriftStatus(Base):
    __tablename__ = "drift_status"
    id = Column(Integer, primary_key=True, index=True)
    feature = Column(String, index=True)
    p_value = Column(Float)
    drifted = Column(Boolean, default=False, index=True)
    threshold = Column(Float, default=0.05)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class ModelMeta(Base):
    __tablename__ = "models"
    id = Column(Integer, primary_key=True, index=True)
    version = Column(String, unique=True, index=True)
    path = Column(String)
    scaler_path = Column(String, nullable=True)
    hyperparams = Column(Text, nullable=True)
    metrics = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

class Metric(Base):
    __tablename__ = "metrics"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    value = Column(Float)
    labels = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
