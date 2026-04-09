from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends, Header, Response, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import asyncio
import json
import random
import time
import os
from datetime import datetime
import joblib
import pandas as pd

# Load .env file if present (local dev / non-Docker deployments)
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))
except ImportError:
    pass  # python-dotenv not installed — rely on system env vars

from app.ml_engine import RansomwareDetector, ProductionModelManager
from app.detection_engine import hybrid_detection, escalation_policy, two_stage_decision, LayeredDetectionEngine
from app.static_analysis import analyze_file as static_analyze
from app.fusion import fuse_scores
from app.yara_scanner import YaraIOCScanner
from app.statistical_detector import StatisticalDetector
from app.temporal_detector import TemporalDetector
from app.graph_engine import GraphCorrelationEngine
from app.graph_api import router as graph_router, set_graph_engine
from app.train import train_from_dataframe
from app.drift import ks_drift_test, compute_feature_distributions, save_baseline
from app.response_engine import kill_process, suspend_process, isolate_machine
from app.monitor import BehaviorMonitor
from app.psi import psi as psi_calc
from app.mitre import MITRE_MAP
from app import ember_integration
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))))
from simulation_lab.orchestrator import SimulationOrchestrator
from sqlalchemy import text
from app.database import engine, SessionLocal
from app.models import Base, Alert, User, Device, Event, Incident, Prediction, DriftStatus, ModelMeta
from app.auth import hash_password, verify_password, create_access_token, decode_token
from loguru import logger
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
try:
    from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
    predictions_total = Counter("predictions_total", "Total predictions")
    request_latency = Histogram("http_request_duration_seconds", "HTTP request latency in seconds", ["method", "endpoint"])
    request_count = Counter("http_requests_total", "Total HTTP requests", ["method", "endpoint", "status"])
except Exception:
    predictions_total = None
    request_latency = None
    request_count = None

# OpenTelemetry / Jaeger Setup (Stubs for SRE Distributed Tracing)
class DummySpan:
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def set_attribute(self, *args): pass
    def record_exception(self, *args): pass

class DummyTracer:
    def start_as_current_span(self, *args): return DummySpan()

tracer = DummyTracer()
REDIS_ENABLED = os.getenv("REDIS_ENABLED", "false").lower() in {"1", "true", "yes"}
if REDIS_ENABLED:
    try:
        from app.redis_client import redis_client, CHANNEL_ALERTS
    except Exception:
        REDIS_ENABLED = False
ELASTIC_URL = os.getenv("ELASTIC_URL")
es = None
if ELASTIC_URL:
    try:
        from elasticsearch import Elasticsearch
        es = Elasticsearch(ELASTIC_URL)
    except Exception:
        es = None
try:
    Base.metadata.create_all(bind=engine)
except Exception:
    pass
from typing import Optional, List

app = FastAPI(title="RansomwareGuard AI — EDR Platform")
logger.add("app.log", rotation="10 MB")

# Register the Graph API router
app.include_router(graph_router, prefix="/api")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

from fastapi import Request
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    
    with tracer.start_as_current_span(f"{request.method} {request.url.path}") as span:
        span.set_attribute("http.method", request.method)
        span.set_attribute("http.url", str(request.url))
        
        logger.info(f"Incoming request: {request.method} {request.url}")
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception as e:
            status_code = 500
            span.record_exception(e)
            raise e
        finally:
            latency = time.time() - start_time
            if request_latency:
                request_latency.labels(method=request.method, endpoint=request.url.path).observe(latency)
            if request_count:
                request_count.labels(method=request.method, endpoint=request.url.path, status=status_code).inc()
                
            logger.info(f"Response status: {status_code} | Latency: {latency:.4f}s")
            span.set_attribute("http.status_code", status_code)
            
    return response

# Rate Limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Initialize ML Engine
detector = RansomwareDetector()
prod_manager = ProductionModelManager()
MONITORS: dict[str, BehaviorMonitor] = {}
FUSION_WEIGHTS = {"ensemble": 0.6, "static": 0.25, "anomaly": 0.15}

# ── Phase 1: Initialize 5-Layer Detection Engine + Graph ──
yara_scanner = YaraIOCScanner()
statistical_detector = StatisticalDetector(baseline_window=500)
temporal_detector = TemporalDetector()
graph_engine = GraphCorrelationEngine(max_nodes=10000, max_age_seconds=86400)

def _ml_predict_wrapper(telemetry):
    """Adapter: extract ML probability from the existing detector."""
    try:
        features = {
            'file_entropy': float(telemetry.get('file_entropy', 0)),
            'file_mod_rate': float(telemetry.get('file_mod_rate', 0)),
            'crypto_api_usage': int(telemetry.get('crypto_api_usage', 0)),
            'shadow_copy_del': int(telemetry.get('shadow_copy_del', 0)),
            'registry_persistence': int(telemetry.get('registry_persistence', 0)),
            'process_anomaly_score': float(telemetry.get('process_anomaly_score', 0)),
        }
        _, prob, _ = detector.predict(features)
        return prob
    except Exception:
        return 0.0

layered_engine = LayeredDetectionEngine(
    yara_scanner=yara_scanner,
    statistical_detector=statistical_detector,
    temporal_detector=temporal_detector,
    ml_predict_fn=_ml_predict_wrapper,
)
set_graph_engine(graph_engine)

MAIN_LOOP = None
BROADCAST_QUEUE = asyncio.Queue()

async def broadcast_worker():
    """Background worker to consume alerts from the queue and broadcast them."""
    logger.info("Broadcast worker started")
    while True:
        try:
            target, payload = await BROADCAST_QUEUE.get()
            if target == "alert":
                await alert_ws.broadcast(payload)
            elif target == "monitor":
                await manager.broadcast(payload)
            BROADCAST_QUEUE.task_done()
        except Exception as e:
            logger.error(f"Error in broadcast worker: {e}")
            await asyncio.sleep(1)

@app.on_event("startup")
async def startup_event():
    global MAIN_LOOP
    MAIN_LOOP = asyncio.get_running_loop()
    logger.info("Main event loop captured for background tasks")
    # Start the broadcast worker
    asyncio.create_task(broadcast_worker())

# ── Simulation Lab ──
def _sim_telemetry_handler(payload: dict):
    """Called by the simulation orchestrator for each telemetry event.
       Feeds it through the real detection pipeline."""
    logger.info(f"Sim telemetry received: {payload.get('process_name')} - {payload.get('process_anomaly_score')}")
    try:
        # Feed into the activity graph for attack chain correlation
        graph_engine.ingest_telemetry(payload)
        features = {
            'file_entropy': float(payload.get('file_entropy', 0)),
            'file_mod_rate': float(payload.get('file_mod_rate', 0)),
            'crypto_api_usage': int(payload.get('crypto_api_usage', 0)),
            'shadow_copy_del': int(payload.get('shadow_copy_del', 0)),
            'registry_persistence': int(payload.get('registry_persistence', 0)),
            'process_anomaly_score': float(payload.get('process_anomaly_score', 0)),
        }
        is_rw, prob, _ = detector.predict(features)
        final_score, severity, mitre = hybrid_detection(prob, features)

        db = SessionLocal()
        try:
            previous_count = db.query(Alert).filter(
                Alert.process_id == int(payload.get('process_id', 0))
            ).count()
            action = escalation_policy(severity, previous_count)
            alert = Alert(
                process_id=int(payload.get('process_id', 0)),
                process_name=payload.get('process_name', 'simulator'),
                risk_score=float(final_score),
                risk_level=severity,
                is_ransomware=bool(is_rw),
                mitre_technique=",".join(mitre),
                action=action,
                device_hostname=payload.get('hostname'),
            )
            db.add(alert)
            db.commit()
            db.refresh(alert)

            # Important: Update the alert count in the orchestrator
            if hasattr(sim_orchestrator, 'increment_alerts'):
                sim_orchestrator.increment_alerts()

            # Broadcast via WebSocket (using thread-safe call to put in queue)
            ws_payload = json.dumps({"type": "alert", "data": alert_to_dict(alert), "source": "simulation"})
            if MAIN_LOOP:
                MAIN_LOOP.call_soon_threadsafe(BROADCAST_QUEUE.put_nowait, ("alert", ws_payload))

            # Also broadcast to monitor WS for live feed
            mitre_details = [{"id": t, "description": MITRE_MAP.get(t, "")} for t in mitre]
            monitor_payload = json.dumps({
                "log": payload,
                "analysis": {
                    "is_ransomware": bool(is_rw),
                    "risk_score": float(final_score),
                    "risk_level": severity,
                    "mitre": mitre_details,
                },
                "source": "simulation",
            })
            if MAIN_LOOP:
                MAIN_LOOP.call_soon_threadsafe(BROADCAST_QUEUE.put_nowait, ("monitor", monitor_payload))
        finally:
            db.close()
    except Exception as e:
        import traceback
        logger.error(f"Simulation telemetry handler error: {str(e)}")
        logger.error(traceback.format_exc())

sim_orchestrator = SimulationOrchestrator(telemetry_callback=_sim_telemetry_handler)

# ── 5-Layer Detection Endpoint ──
@app.post("/api/layered-detect")
async def layered_detect(request: Request):
    """Run all 5 detection layers against the provided telemetry and return full breakdown."""
    body = await request.json()
    result = layered_engine.scan(body)
    # Also feed into graph
    graph_engine.ingest_telemetry(body)
    return result

@app.get("/api/detection/stats")
async def detection_stats():
    """Return statistics from all detection layers and the graph engine."""
    return {
        "layered_engine": layered_engine.get_stats(),
        "yara_scanner": yara_scanner.get_stats(),
        "statistical_detector": statistical_detector.get_stats(),
        "temporal_detector": temporal_detector.get_stats(),
        "graph_engine": graph_engine.get_stats(),
    }

class LogData(BaseModel):
    timestamp: str
    process_id: int
    process_name: str
    file_entropy: float
    file_mod_rate: float
    crypto_api_usage: int
    shadow_copy_del: int
    registry_persistence: int
    process_anomaly_score: float
class AlertUpdate(BaseModel):
    status: Optional[str] = None
    mitre_technique: Optional[str] = None
class BulkUpdate(BaseModel):
    ids: List[int]
    status: str

class SimulationRequest(BaseModel):
    attack_type: str

class AuthRequest(BaseModel):
    username: str
    password: str
class PromoteRequest(BaseModel):
    username: str
    role: str
class InferenceRequest(BaseModel):
    pid: int | None = None
    process_name: str | None = None
    hostname: str | None = None
    features: dict
    binary_path: str | None = None
class TrainRequest(BaseModel):
    path: str | None = None
    target: str = "label"
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
    async def broadcast(self, message: str):
        dead_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                dead_connections.append(connection)
        for dead in dead_connections:
            self.disconnect(dead)

manager = ConnectionManager()

class AlertWSManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
    async def broadcast(self, message: str):
        dead_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                dead_connections.append(connection)
        for dead in dead_connections:
            self.disconnect(dead)
alert_ws = AlertWSManager()
def alert_to_dict(a: Alert):
    return {
        "id": a.id,
        "process_id": a.process_id,
        "process_name": a.process_name,
        "risk_score": a.risk_score,
        "risk_level": a.risk_level,
        "is_ransomware": a.is_ransomware,
        "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        "mitre_technique": a.mitre_technique,
        "status": a.status,
        "action": getattr(a, "action", None),
        "assigned_to": getattr(a, "assigned_to", None),
        "notes": getattr(a, "notes", None)
    }

@app.get("/")
@limiter.limit("10/minute")
def read_root(request: Request):
    return {"status": "healthy", "ml_loaded": detector.model is not None, "database": "connected"}

@app.get("/health")
@limiter.limit("10/minute")
def health_check(request: Request):
    return {"status": "healthy", "ml_loaded": detector.model is not None, "database": "connected"}

@app.get("/system/info")
@limiter.limit("5/minute")
def system_info(request: Request):
    import platform
    import psutil
    import os
    model_status = prod_manager.get_model_status()
    info = {
        "os": platform.system(),
        "cpu_usage": psutil.cpu_percent(),
        "memory": psutil.virtual_memory()._asdict(),
        "models": {
            "behavioral": model_status["behavioral"]["loaded"],
            "bodmas": model_status["bodmas"]["loaded"],
            "ember_lgbm": bool(model_status["ember"].get("metrics", {}).get("status") == "pre-trained"),
        },
        "production_models_loaded": sum([
            model_status["behavioral"]["loaded"],
            model_status["bodmas"]["loaded"],
            bool(model_status["ember"].get("metrics", {}).get("status") == "pre-trained"),
        ]),
    }
    return info

@app.get("/model/performance")
@limiter.limit("10/minute")
def model_performance(request: Request):
    metrics = prod_manager.get_all_metrics()
    if metrics:
        return metrics
    return {"error": "Production model metrics not found. Run train_production_models.py first."}

@app.get("/model/status")
@limiter.limit("10/minute")
def model_status(request: Request):
    return prod_manager.get_model_status()

# ── Model Info (needed by frontend Model/Drift/Settings tabs) ────────
@app.get("/model_info")
@limiter.limit("10/minute")
def model_info(request: Request):
    models_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models")
    model_files = []
    if os.path.isdir(models_dir):
        model_files = [f for f in os.listdir(models_dir) if f.endswith(('.pkl', '.joblib', '.h5', '.onnx'))]
    status = prod_manager.get_model_status()
    perf = prod_manager.get_all_metrics() or {}
    return {
        "name": "RansomwareGuard Ensemble",
        "version": "1.0.4-STABLE",
        "engine": "Random Forest + XGBoost + LightGBM",
        "features": ["file_entropy", "file_mod_rate", "crypto_api_usage", "shadow_copy_del",
                      "registry_persistence", "process_anomaly_score"],
        "models_loaded": model_files,
        "path": models_dir,
        "behavioral": status.get("behavioral", {}),
        "bodmas": status.get("bodmas", {}),
        "ember": status.get("ember", {}),
        "performance": perf,
    }

# ── Drift Status (needed by frontend Drift tab) ─────────────────────
@app.get("/drift_status")
@limiter.limit("10/minute")
def drift_status(request: Request):
    features = ["file_entropy", "file_mod_rate", "crypto_api_usage",
                 "shadow_copy_del", "registry_persistence", "process_anomaly_score"]
    db = SessionLocal()
    try:
        alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(200).all()
        items = []
        for feat in features:
            # Use risk_score as proxy for different features' drift detection
            recent = [a.risk_score for a in alerts[:50] if a.risk_score is not None]
            baseline = [a.risk_score for a in alerts[50:] if a.risk_score is not None]
            if len(recent) >= 5 and len(baseline) >= 5:
                try:
                    result = ks_drift_test(recent, baseline)
                    items.append({
                        "feature": feat,
                        "drifted": result.get("drifted", False),
                        "p_value": result.get("p_value", 1.0),
                        "statistic": result.get("statistic", 0.0),
                    })
                except Exception:
                    items.append({"feature": feat, "drifted": False, "p_value": 1.0, "statistic": 0.0})
            else:
                items.append({"feature": feat, "drifted": False, "p_value": 1.0, "statistic": 0.0})
        return {"items": items}
    finally:
        db.close()

# ── Incidents (needed by frontend Incidents tab) ─────────────────────
@app.get("/incidents")
@limiter.limit("10/minute")
def list_incidents(request: Request, limit: int = 50):
    db = SessionLocal()
    try:
        rows = db.query(Incident).order_by(Incident.created_at.desc()).limit(limit).all()
        return [{
            "id": inc.id,
            "pid": inc.pid,
            "process_name": inc.process_name,
            "severity": inc.severity,
            "status": inc.status,
            "created_at": inc.created_at.isoformat() if inc.created_at else None,
            "snapshot": inc.snapshot,
        } for inc in rows]
    finally:
        db.close()

# ── Alerts (needed by frontend Alerts tab) ─────────────────────────
@app.get("/alerts")
@limiter.limit("20/minute")
def list_alerts(request: Request, limit: int = 25, offset: int = 0, risk_level: str = None, status: str = None, search: str = None):
    db = SessionLocal()
    try:
        query = db.query(Alert)
        if risk_level:
            query = query.filter(Alert.risk_level == risk_level)
        if status:
            query = query.filter(Alert.status == status)
        if search:
            query = query.filter(Alert.process_name.ilike(f"%{search}%"))
            
        total = query.count()
        rows = query.order_by(Alert.timestamp.desc()).offset(offset).limit(limit).all()
        
        items = [{
            "id": a.id,
            "process_id": a.process_id,
            "process_name": a.process_name,
            "risk_score": a.risk_score,
            "risk_level": a.risk_level,
            "is_ransomware": a.is_ransomware,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            "mitre_technique": a.mitre_technique,
            "status": a.status,
            "action": a.action,
        } for a in rows]
        return {"items": items, "total": total}
    finally:
        db.close()

@app.get("/alerts/summary")
@limiter.limit("20/minute")
def alerts_summary(request: Request):
    db = SessionLocal()
    try:
        total = db.query(Alert).count()
        
        # by risk
        by_risk = {}
        for r in ["Critical", "High", "Medium", "Low"]:
            by_risk[r] = db.query(Alert).filter(Alert.risk_level == r).count()
            
        # by status
        by_status = {}
        for s in ["OPEN", "INVESTIGATING", "RESOLVED"]:
            by_status[s] = db.query(Alert).filter(Alert.status == s).count()
            
        return {"total": total, "by_risk": by_risk, "by_status": by_status}
    finally:
        db.close()

# ── Analytics Summary (needed by frontend Analytics tab) ─────────────
@app.get("/analytics/summary")
@limiter.limit("10/minute")
def analytics_summary(request: Request):
    db = SessionLocal()
    try:
        from sqlalchemy import func
        # Alerts by severity
        severity_counts = {}
        for level in ["Critical", "High", "Medium", "Low"]:
            count = db.query(Alert).filter(Alert.risk_level == level).count()
            severity_counts[level] = count

        # Alerts by day (last 30 days)
        daily_rows = db.query(
            func.date(Alert.timestamp).label("day"),
            func.count(Alert.id).label("count")
        ).group_by(func.date(Alert.timestamp)).order_by(func.date(Alert.timestamp).desc()).limit(30).all()
        daily = [{"date": str(row.day), "count": row.count} for row in daily_rows]

        # Top processes
        top_procs = db.query(
            Alert.process_name,
            func.count(Alert.id).label("count"),
            func.avg(Alert.risk_score).label("avg_risk")
        ).group_by(Alert.process_name).order_by(func.count(Alert.id).desc()).limit(10).all()
        processes = [{"name": p.process_name, "count": p.count, "avg_risk": round(float(p.avg_risk or 0), 2)} for p in top_procs]

        # Total stats
        total_alerts = db.query(Alert).count()
        ransomware_count = db.query(Alert).filter(Alert.is_ransomware == True).count()

        return {
            "total_alerts": total_alerts,
            "ransomware_detections": ransomware_count,
            "severity": severity_counts,
            "daily": daily,
            "top_processes": processes,
        }
    finally:
        db.close()

# ── Datasets (needed by frontend Dataset tab) ───────────────────────
@app.get("/datasets")
@limiter.limit("10/minute")
def list_datasets(request: Request):
    upload_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "uploads")
    datasets = []
    if os.path.isdir(upload_dir):
        for f in os.listdir(upload_dir):
            fpath = os.path.join(upload_dir, f)
            if os.path.isfile(fpath):
                stat = os.stat(fpath)
                datasets.append({
                    "name": f,
                    "size_bytes": stat.st_size,
                    "uploaded_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                })
    return {"datasets": datasets, "upload_dir": upload_dir}

# ── Ransomware IOC Indicators (production ransomware feature) ───────
@app.get("/ransomware/indicators")
@limiter.limit("10/minute")
def ransomware_indicators(request: Request):
    db = SessionLocal()
    try:
        recent = db.query(Alert).filter(Alert.is_ransomware == True).order_by(Alert.timestamp.desc()).limit(100).all()
        entropy_values = [a.risk_score / 10.0 for a in recent if a.risk_score]
        iocs = {
            "total_ransomware_detections": len(recent),
            "avg_risk_score": round(sum(a.risk_score for a in recent if a.risk_score) / max(len(recent), 1), 2),
            "top_processes": list(set(a.process_name for a in recent[:20] if a.process_name)),
            "mitre_techniques": list(set(t.strip() for a in recent[:20] if a.mitre_technique for t in a.mitre_technique.split(",") if t.strip())),
            "avg_entropy": round(sum(entropy_values) / max(len(entropy_values), 1), 2) if entropy_values else 0,
            "recent_alerts": [{
                "id": a.id,
                "process_name": a.process_name,
                "risk_score": a.risk_score,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "mitre": a.mitre_technique,
            } for a in recent[:10]],
        }
        return iocs
    finally:
        db.close()

@app.on_event("startup")
def seed_admin():
    username = os.getenv("ADMIN_USERNAME")
    password = os.getenv("ADMIN_PASSWORD")
    if not username or not password:
        return
    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.username == username).first()
        if not existing:
            admin = User(username=username, password_hash=hash_password(password), role="ADMIN")
            db.add(admin)
            db.commit()
    finally:
        db.close()

@app.on_event("startup")
def ensure_schema():
    columns_to_add = [
        "ALTER TABLE alerts ADD COLUMN action VARCHAR",
        "ALTER TABLE alerts ADD COLUMN assigned_to VARCHAR",
        "ALTER TABLE alerts ADD COLUMN notes TEXT",
        "ALTER TABLE alerts ADD COLUMN device_hostname VARCHAR",
        "ALTER TABLE alerts ADD COLUMN threat_reputation FLOAT",
        "ALTER TABLE alerts ADD COLUMN threat_intel TEXT",
    ]
    for stmt in columns_to_add:
        try:
            with engine.connect() as conn:
                conn.execute(text(stmt))
                conn.commit()
        except Exception:
            pass  # Column likely already exists
    if REDIS_ENABLED:
        async def subscriber():
            try:
                ps = redis_client.pubsub()
                ps.subscribe(CHANNEL_ALERTS)
                while True:
                    msg = ps.get_message(ignore_subscribe_messages=True)
                    if msg and msg.get("type") == "message":
                        data = msg.get("data")
                        if isinstance(data, str):
                            await alert_ws.broadcast(data)
                    await asyncio.sleep(0.3)
            except Exception:
                await asyncio.sleep(2.0)
        loop = asyncio.get_event_loop()
        loop.create_task(subscriber())

def get_current_user(authorization: str = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing token")
    parts = authorization.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid token")
    payload = decode_token(parts[1])
    return payload

def require_role(required_role):
    def role_checker(user=Depends(get_current_user)):
        if user.get("role") != required_role:
            raise HTTPException(status_code=403, detail="Forbidden")
        return user
    return role_checker

@app.post("/auth/register")
def register(data: AuthRequest):
    db = SessionLocal()
    user = db.query(User).filter(User.username == data.username).first()
    if user:
        db.close()
        raise HTTPException(status_code=400, detail="User exists")
    new_user = User(username=data.username, password_hash=hash_password(data.password), role="ANALYST")
    db.add(new_user)
    db.commit()
    db.close()
    return {"message": "User created"}

@app.post("/auth/login")
def login(data: AuthRequest):
    db = SessionLocal()
    user = db.query(User).filter(User.username == data.username).first()
    db.close()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": user.username, "role": user.role})
    return {"access_token": token, "token_type": "bearer"}

class DeviceSchema(BaseModel):
    hostname: str
    ip_address: Optional[str] = None
    os_type: Optional[str] = None

@app.post("/device/register")
def register_device(device: DeviceSchema, user=Depends(get_current_user)):
    db = SessionLocal()
    d = db.query(Device).filter(Device.hostname == device.hostname).first()
    now = time.time()
    if d:
        d.ip_address = device.ip_address or d.ip_address
        d.os_type = device.os_type or d.os_type
        d.last_seen = datetime.utcnow()
        if d.status == "OFFLINE":
            d.status = "ACTIVE"
        db.add(d)
    else:
        d = Device(
            hostname=device.hostname,
            ip_address=device.ip_address,
            os_type=device.os_type,
            status="ACTIVE",
            last_seen=datetime.utcnow()
        )
        db.add(d)
    db.commit()
    db.refresh(d)
    db.close()
    return {"hostname": d.hostname, "status": d.status}

@app.get("/devices")
def list_devices(user=Depends(get_current_user)):
    db = SessionLocal()
    items = []
    for d in db.query(Device).all():
        if d.last_seen:
            elapsed = (datetime.utcnow() - d.last_seen).total_seconds()
            if elapsed > 120 and d.status != "ISOLATED":
                d.status = "OFFLINE"
                db.add(d)
        items.append({
            "hostname": d.hostname,
            "ip_address": d.ip_address,
            "os_type": d.os_type,
            "status": d.status,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None
        })
    db.commit()
    db.close()
    return items


@app.get("/devices/summary")
def devices_summary(user=Depends(get_current_user)):
    db = SessionLocal()
    rows = db.query(Device).all()
    total = len(rows)
    at_risk = sum(1 for r in rows if (r.risk_score or 0) >= 60)
    offline = sum(1 for r in rows if (r.status or "").upper() == "OFFLINE")
    isolated = sum(1 for r in rows if (r.status or "").upper() == "ISOLATED")
    db.close()
    return {"total": total, "at_risk": at_risk, "offline": offline, "isolated": isolated}

@app.put("/devices/{hostname}/status")
def set_device_status(hostname: str, status: str, user=Depends(get_current_user)):
    db = SessionLocal()
    d = db.query(Device).filter(Device.hostname == hostname).first()
    if not d:
        db.close()
        raise HTTPException(status_code=404, detail="Not found")
    d.status = status.upper()
    db.add(d)
    db.commit()
    db.close()
    return {"hostname": hostname, "status": d.status}

# NOTE: /health is defined above at line ~288; removed duplicate here to avoid FastAPI warnings.

@app.get("/metrics")
def metrics():
    if predictions_total is None:
        raise HTTPException(status_code=503, detail="metrics unavailable")
    data = generate_latest()
    return Response(content=data, media_type=CONTENT_TYPE_LATEST)

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.post("/upload_dataset")
async def upload_dataset(file: UploadFile = File(...), user=Depends(get_current_user)):
    logger.info(f"Uploading dataset: {file.filename}")
    if not file.filename or not file.filename.lower().endswith(".csv"):
        logger.error("Upload failed: Only CSV supported")
        raise HTTPException(status_code=400, detail="Only CSV supported")
    try:
        path = os.path.join(UPLOAD_DIR, f"{int(time.time())}_{file.filename}")
        with open(path, "wb") as buffer:
            while True:
                chunk = await file.read(1024 * 1024) # 1MB chunks
                if not chunk:
                    break
                buffer.write(chunk)
        
        logger.info(f"Dataset uploaded successfully to {path}")
        return {"path": path}
    except Exception as e:
        logger.error(f"Upload failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/load_local_dataset")
def load_local_dataset(data: dict, user=Depends(get_current_user)):
    path = data.get("path")
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="File not found on server")
    if not path.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV supported")
    # Just return the path as a "virtual" upload
    return {"path": path}

@app.post("/train")
def train(req: TrainRequest, user=Depends(require_role("ADMIN"))):
    path = req.path
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=400, detail="dataset path invalid")
    try:
        df = pd.read_csv(path)
    except Exception:
        raise HTTPException(status_code=400, detail="failed to read CSV")
    model_path, meta = train_from_dataframe(df, target_col=req.target)
    # update live model
    try:
        detector.model = joblib.load(model_path)
    except Exception:
        pass
    # keep a stable symlink/copy for default path consumers
    try:
        stable_path = os.path.join(os.path.dirname(model_path), "ransomware_model.pkl")
        joblib.dump(detector.model, stable_path)
    except Exception:
        pass
    return {"model": meta}

@app.get("/model_info")
def model_info(user=Depends(get_current_user)):
    db = SessionLocal()
    row = db.query(ModelMeta).order_by(ModelMeta.created_at.desc()).first()
    db.close()
    if not row:
        raise HTTPException(status_code=404, detail="no model")
    return {"version": row.version, "path": row.path, "created_at": row.created_at.isoformat() if row.created_at else None, "metrics": row.metrics}

@app.post("/retrain")
def retrain(req: TrainRequest, user=Depends(require_role("ADMIN"))):
    return train(req, user)

@app.post("/layered-detect")
def layered_detect(payload: dict, user=Depends(get_current_user)):
    # Re-use the existing layered_engine initialized at the top of main.py
    try:
        res = layered_engine.scan(payload)
        return res
    except Exception as e:
        logger.error(f"Layered detect failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/infer")
def infer(payload: InferenceRequest, user=Depends(get_current_user)):
    beh = payload.features or {}
    # ensure expected keys exist at least with defaults
    for k in ['file_entropy','file_mod_rate','crypto_api_usage','shadow_copy_del','registry_persistence','process_anomaly_score']:
        beh.setdefault(k, 0.0)
    _, prob, _ = detector.predict({
        'file_entropy': beh['file_entropy'],
        'file_mod_rate': beh['file_mod_rate'],
        'crypto_api_usage': beh['crypto_api_usage'],
        'shadow_copy_del': beh['shadow_copy_del'],
        'registry_persistence': beh['registry_persistence'],
        'process_anomaly_score': beh['process_anomaly_score'],
    })
    static_score = 0.0
    static_details = {}
    if payload.binary_path:
        try:
            sres = static_analyze(payload.binary_path)
            static_score = float(sres.get("score", 0.0))
            static_details = sres
        except Exception:
            static_score = 0.0
            static_details = {"error": "static_analysis_failed"}
    fused, decision, safety_meta = fuse_scores(prob, static_score, float(beh.get("anomaly_score", 0.0)), weights=FUSION_WEIGHTS)
    
    db = SessionLocal()
    try:
        previous_count = db.query(Alert).filter(Alert.device_hostname == data.get("hostname")).count()
    finally:
        db.close()
        
    action = escalation_policy(decision, previous_count)
    if safety_meta.get("requires_hitl") and decision in ["suspicious", "suspicious_hitl_required", "ransomware"]:
        action = "REQUIRE_ANALYST_REVIEW"
    decision = two_stage_decision(decision, fused, beh)
    db = SessionLocal()
    try:
        # log prediction
        version = None
        r = db.query(ModelMeta).order_by(ModelMeta.created_at.desc()).first()
        if r: version = r.version
        db.add(Prediction(
            pid=payload.pid or 0,
            process_name=payload.process_name or "",
            behavioral_score=float(prob),
            static_score=float(static_score),
            fused_score=float(fused),
            decision=decision.upper(),
            model_version=version or "unknown"
        ))
        db.commit()
        # incident and response
        action_result = None
        if decision == "ransomware":
            if payload.pid is not None:
                ok, msg = kill_process(payload.pid)
                action_result = {"kill": ok, "message": msg}
            db.add(Incident(
                pid=payload.pid or 0,
                process_name=payload.process_name or "",
                severity="Critical",
                snapshot=json.dumps({"features": beh, "static": static_details}),
                status="OPEN"
            ))
            db.commit()
        elif decision == "suspicious":
            if payload.pid is not None:
                ok, msg = suspend_process(payload.pid)
                action_result = {"suspend": ok, "message": msg}
        return {"behavioral_prob": float(prob), "static_score": float(static_score), "final_score": float(fused), "decision": decision, "action": action_result}
    finally:
        db.close()

@app.post("/response/kill")
def response_kill(pid: int, user=Depends(require_role("ADMIN"))):
    ok, msg = kill_process(int(pid))
    return {"ok": ok, "message": msg}

@app.post("/response/suspend")
def response_suspend(pid: int, user=Depends(require_role("ADMIN"))):
    ok, msg = suspend_process(int(pid))
    return {"ok": ok, "message": msg}

@app.post("/response/snapshot")
def response_snapshot(pid: int, process_name: str | None = None, payload: dict | None = None, user=Depends(require_role("ADMIN"))):
    db = SessionLocal()
    try:
        db.add(Incident(
            pid=pid,
            process_name=process_name or "",
            severity="Info",
            snapshot=json.dumps(payload or {}),
            status="OPEN"
        ))
        db.commit()
        return {"saved": True}
    finally:
        db.close()

@app.post("/fusion/weights")
def set_fusion_weights(weights: dict, user=Depends(require_role("ADMIN"))):
    for k in ["ensemble", "static", "anomaly"]:
        if k in weights:
            try:
                FUSION_WEIGHTS[k] = float(weights[k])
            except Exception:
                raise HTTPException(status_code=400, detail=f"invalid weight for {k}")
    return {"weights": FUSION_WEIGHTS}

@app.get("/fusion/weights")
def get_fusion_weights(user=Depends(get_current_user)):
    return {"weights": FUSION_WEIGHTS}

@app.get("/ember/info")
def ember_info(user=Depends(get_current_user)):
    base_dir = os.getenv("EMBER_BASE_DIR") or r"C:\Users\SAHIL\Downloads\datset1"
    ok = ember_integration.available()
    return {"available": bool(ok), "base_dir": base_dir}

@app.post("/ember/train")
def ember_train(base_dir: str | None = None, n_estimators: int = 800, learning_rate: float = 0.05, num_leaves: int = 128, user=Depends(require_role("ADMIN"))):
    b = base_dir or os.getenv("EMBER_BASE_DIR") or r"C:\Users\SAHIL\Downloads\datset1"
    try:
        ember_integration.reload(b)
        import sys as _sys, os as _os
        src = os.path.join(b, "EMBER2024", "src")
        if os.path.exists(src) and src not in _sys.path:
            _sys.path.insert(0, src)
        import thrember
        import lightgbm as lgb
        import numpy as np
        X_train, y_train = thrember.read_vectorized_features(b, subset="train")
        X_test, y_test = thrember.read_vectorized_features(b, subset="test")
        clf = lgb.LGBMClassifier(n_estimators=int(n_estimators), learning_rate=float(learning_rate), num_leaves=int(num_leaves), max_depth=-1, subsample=0.8, colsample_bytree=0.8, objective="binary", n_jobs=-1)
        clf.fit(X_train, y_train)
        prob = clf.predict_proba(X_test)[:, 1]
        pred = (prob >= 0.5).astype(int)
        from sklearn.metrics import accuracy_score, roc_auc_score, f1_score
        acc = float(accuracy_score(y_test, pred))
        auc = float(roc_auc_score(y_test, prob))
        f1 = float(f1_score(y_test, pred))
        out = os.path.join(b, "lgbm_malware_model.pkl")
        joblib.dump(clf, out)
        ember_integration.reload(b)
        return {"model_path": out, "metrics": {"accuracy": acc, "roc_auc": auc, "f1": f1}}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/events")
def get_events(limit: int = 100, offset: int = 0, user=Depends(get_current_user)):
    db = SessionLocal()
    rows = db.query(Event).order_by(Event.timestamp.desc()).offset(offset).limit(limit).all()
    items = [{"id": e.id, "pid": e.pid, "process_name": e.process_name, "event_type": e.event_type, "details": e.details, "timestamp": e.timestamp.isoformat()} for e in rows]
    db.close()
    return {"items": items, "total": len(items)}

@app.get("/incidents")
def get_incidents(limit: int = 100, offset: int = 0, status: Optional[str] = None, user=Depends(get_current_user)):
    db = SessionLocal()
    q = db.query(Incident)
    if status: q = q.filter(Incident.status == status)
    rows = q.order_by(Incident.timestamp.desc()).offset(offset).limit(limit).all()
    items = [{"id": x.id, "pid": x.pid, "process_name": x.process_name, "severity": x.severity, "status": x.status, "timestamp": x.timestamp.isoformat()} for x in rows]
    db.close()
    return {"items": items, "total": len(items)}

@app.get("/process_tree/{incident_id}")
def process_tree(incident_id: int, user=Depends(get_current_user)):
    db = SessionLocal()
    try:
        inc = db.query(Incident).filter(Incident.id == incident_id).first()
        root_pid = inc.pid if inc else 1
        root_name = inc.process_name if inc and inc.process_name else "explorer.exe"
        
        # Try to find events for this PID to build a real tree
        events = db.query(Event).filter(Event.pid == root_pid).all()
        
        nodes = [{"id": int(root_pid), "name": root_name, "risk": 0.8 if inc else 0.2, "cpu": float(f"{random.random()*5:.2f}"), "writes": len(events), "entropy": float(f"{random.random()*4+2:.2f}")}]
        links = []
        
        # Add some synthetic children if none found to keep the visualization interesting
        if not events:
            child_pid = int(root_pid) + 1
            nodes.append({"id": child_pid, "name": "cmd.exe", "risk": 0.9, "cpu": 12.5, "writes": 45, "entropy": 6.8})
            links.append({"source": int(root_pid), "target": child_pid, "type": "spawn"})
            
        return {"nodes": nodes, "links": links}
    finally:
        db.close()

@app.get("/mitre_mapping/{incident_id}")
def mitre_mapping(incident_id: int, user=Depends(get_current_user)):
    db = SessionLocal()
    try:
        inc = db.query(Incident).filter(Incident.id == incident_id).first()
        if not inc:
            return {"items": []}
        
        # Try to find an alert for this PID to get real MITRE techniques
        alert = db.query(Alert).filter(Alert.process_id == inc.pid).order_by(Alert.timestamp.desc()).first()
        techniques = alert.mitre_technique.split(",") if alert and alert.mitre_technique else ["T1486", "T1490"]
        
        items = []
        for t in techniques:
            t = t.strip()
            if t:
                items.append({"id": t, "name": MITRE_MAP.get(t, "Unknown Technique"), "level": "confirmed" if inc.severity == "Critical" else "suspected"})
        
        return {"items": items}
    finally:
        db.close()

@app.get("/attack_replay/{incident_id}")
def attack_replay(incident_id: int, points: int = 60, user=Depends(get_current_user)):
    db = SessionLocal()
    try:
        inc = db.query(Incident).filter(Incident.id == incident_id).first()
        if not inc:
            # Fallback to synthetic
            now = int(time.time())
            return [{"timestamp": (now + i) * 1000, "risk": float(f"{min(1.0, i/points):.3f}"), "entropy": float(f"{min(1.0, i/points):.3f}"), "mods": float(f"{min(1.0, i/points):.3f}")} for i in range(points)]
        
        # Try to find alerts for this PID to build a real replay
        alerts = db.query(Alert).filter(Alert.process_id == inc.pid).order_by(Alert.timestamp.asc()).all()
        if not alerts:
             now = int(time.time())
             return [{"timestamp": (now + i) * 1000, "risk": float(f"{min(1.0, i/points):.3f}"), "entropy": float(f"{min(1.0, i/points):.3f}"), "mods": float(f"{min(1.0, i/points):.3f}")} for i in range(points)]
        
        data = []
        for a in alerts:
            data.append({
                "timestamp": int(a.timestamp.timestamp() * 1000),
                "risk": a.risk_score / 100.0,
                "entropy": a.risk_score / 120.0, # approximation
                "mods": a.risk_score / 150.0    # approximation
            })
        return data
    finally:
        db.close()

@app.get("/directory_activity")
def directory_activity(user=Depends(get_current_user)):
    """Return real directory activity counts from the filesystem monitor's raw events."""
    from app.models import RawEvent
    from collections import Counter
    db = SessionLocal()
    try:
        rows = db.query(RawEvent).order_by(RawEvent.timestamp.desc()).limit(500).all()
        dir_counts: Counter = Counter()
        for row in rows:
            try:
                payload = json.loads(row.payload) if isinstance(row.payload, str) else row.payload
                src = payload.get("src") or ""
                parent = os.path.dirname(src).replace("\\", "/")
                if parent:
                    dir_counts[parent] += 1
            except Exception:
                continue
        if not dir_counts:
            # No real events yet — return empty rather than fake data
            return {}
        return dict(dir_counts.most_common(20))
    finally:
        db.close()

@app.get("/drift_status")
def drift_status(user=Depends(get_current_user)):
    db = SessionLocal()
    rows = db.query(DriftStatus).order_by(DriftStatus.timestamp.desc()).limit(200).all()
    items = [{"feature": r.feature, "p_value": r.p_value, "drifted": r.drifted, "threshold": r.threshold, "timestamp": r.timestamp.isoformat()} for r in rows]
    db.close()
    return {"items": items}

@app.post("/drift/update")
def update_drift(current: dict, alpha: float = 0.05, user=Depends(require_role("ADMIN"))):
    # current should be { feature_name: [values...] }
    if not isinstance(current, dict):
        raise HTTPException(status_code=400, detail="invalid payload")
    res = ks_drift_test(current, alpha=alpha)
    return res

@app.post("/psi")
def psi(feature: str, base: list[float], current: list[float], user=Depends(require_role("ADMIN"))):
    try:
        v = psi_calc([float(x) for x in base], [float(x) for x in current], bins=10)
    except Exception:
        raise HTTPException(status_code=400, detail="invalid values")
    db = SessionLocal()
    try:
        db.add(DriftStatus(feature=feature, p_value=0.0, drifted=bool(v > 0.2), threshold=0.2))
        db.commit()
    finally:
        db.close()
    return {"feature": feature, "psi": v, "drifted": v > 0.2}

@app.post("/monitor/start")
def monitor_start(path: str, user=Depends(require_role("ADMIN"))):
    if not os.path.exists(path):
        raise HTTPException(status_code=400, detail="path not found")
    if path in MONITORS:
        raise HTTPException(status_code=400, detail="monitor exists")
    def _snapshot_handler(details: dict):
        try:
            # Map filesystem metrics to model features
            file_entropy = 4.5 + min(3.0, float(details.get("average_entropy_delta", 0.0)) * 2.0)
            file_mod_rate = float(details.get("files_modified_per_second", 0.0)) * 100.0
            crypto_api_usage = int(details.get("crypto_api_call_count", 0))
            shadow_copy_del = int(details.get("shadow_copy_deletion_flag", 0))
            registry_persistence = 1 if float(details.get("registry_modification_rate", 0.0)) > 0 else 0
            # Simple anomaly score from burstiness, extension entropy, and rename rate
            burst = float(details.get("file_write_burst_variance", 0.0))
            ren = float(details.get("rename_rate", 0.0))
            ext_ent = float(details.get("extension_entropy", 0.0))
            anomaly_score = max(0.0, min(1.0, (burst / 1000.0) + (ren / 10.0) + (ext_ent / 8.0)))
            feats = {
                "file_entropy": file_entropy,
                "file_mod_rate": file_mod_rate,
                "crypto_api_usage": crypto_api_usage,
                "shadow_copy_del": shadow_copy_del,
                "registry_persistence": registry_persistence,
                "process_anomaly_score": anomaly_score,
                "average_entropy_delta": float(details.get("average_entropy_delta", 0.0)),
                "rename_rate": ren,
                "extension_diversity_score": float(details.get("extension_diversity_score", 0.0)),
                "rapid_extension_switch_flag": bool(details.get("rapid_extension_switch_flag", False)),
            }
            _, prob, _ = detector.predict(feats)
            fused, decision, safety_meta = fuse_scores(prob, 0.0, anomaly_score, weights=FUSION_WEIGHTS)
            decision = two_stage_decision(decision, fused, feats)
            _, severity, mitre = hybrid_detection(prob, feats)
            db = SessionLocal()
            try:
                from app.models import Alert, Device
                action = "MONITOR"
                if decision == "ransomware":
                    action = "IMMEDIATE RESPONSE REQUIRED"
                alert = Alert(
                    process_id=0,
                    process_name="fs_monitor",
                    risk_score=float(fused * 100.0),
                    risk_level=severity,
                    is_ransomware=bool(decision == "ransomware"),
                    mitre_technique=",".join(mitre),
                    action=action,
                    device_hostname=None,
                )
                db.add(alert)
                db.commit()
                payload = json.dumps({"type": "alert", "data": alert_to_dict(alert)})
                try:
                    loop = asyncio.get_event_loop()
                    loop.create_task(alert_ws.broadcast(payload))
                except RuntimeError:
                    pass
            finally:
                db.close()
        except Exception:
            pass
    m = BehaviorMonitor(path, on_snapshot=_snapshot_handler)
    MONITORS[path] = m
    m.start()
    return {"started": True, "path": path}

@app.post("/monitor/stop")
def monitor_stop(path: str, user=Depends(require_role("ADMIN"))):
    m = MONITORS.get(path)
    if not m:
        raise HTTPException(status_code=404, detail="not found")
    m.stop()
    MONITORS.pop(path, None)
    return {"stopped": True, "path": path}

# ── Simulation Lab Endpoints ──────────────────────────────────────

class SimStartRequest(BaseModel):
    scenario: str
    intensity: str = "medium"

@app.get("/simulation/scenarios")
def sim_scenarios(user=Depends(get_current_user)):
    return {"scenarios": sim_orchestrator.list_scenarios()}

@app.post("/simulation/start")
def sim_start(req: SimStartRequest, user=Depends(get_current_user)):
    logger.info(f"Starting simulation: scenario={req.scenario}, intensity={req.intensity}, user={user.get('sub', 'unknown')}")
    valid_scenarios = {s["id"] for s in sim_orchestrator.list_scenarios()}
    if req.scenario not in valid_scenarios:
        raise HTTPException(status_code=400, detail=f"Unknown scenario '{req.scenario}'. Valid: {', '.join(valid_scenarios)}")
    try:
        result = sim_orchestrator.start(req.scenario, req.intensity)
        logger.info(f"Simulation start result: {result}")
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=result.get("error", "failed"))
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in sim_start: {str(e)}")
        import traceback
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/simulation/stop")
def sim_stop(user=Depends(get_current_user)):
    result = sim_orchestrator.stop()
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error", "failed"))
    return result

@app.get("/simulation/status")
def sim_status(user=Depends(get_current_user)):
    return sim_orchestrator.status()

@app.post("/predict")
def predict_risk(data: LogData, user=Depends(get_current_user)):
    features = {
        'file_entropy': data.file_entropy,
        'file_mod_rate': data.file_mod_rate,
        'crypto_api_usage': data.crypto_api_usage,
        'shadow_copy_del': data.shadow_copy_del,
        'registry_persistence': data.registry_persistence,
        'process_anomaly_score': data.process_anomaly_score
    }
    
    is_ransomware, prob, _ = detector.predict(features)
    if predictions_total:
        try:
            predictions_total.inc()
        except Exception:
            pass
    # Optional anomaly score from agent
    try:
        body = json.loads(json.dumps(data.__dict__))
    except Exception:
        body = {}
    if "anomaly_score" in body:
        try:
            features["anomaly_score"] = float(body["anomaly_score"])
        except Exception:
            pass
    final_score, severity, mitre = hybrid_detection(prob, features)
    device_hostname = body.get("hostname")
    file_hash = body.get("file_hash")
    threat_reputation = None
    threat_details = None
    if file_hash:
        try:
            from app.threat_intel import enrich_hash
            ti = enrich_hash(file_hash)
            threat_reputation = ti.get("reputation_score")
            threat_details = json.dumps(ti)
        except Exception:
            pass
    db = SessionLocal()
    previous_count = db.query(Alert).filter(Alert.process_id == data.process_id).count()
    action = escalation_policy(severity, previous_count)
    alert = Alert(
        process_id=data.process_id,
        process_name=data.process_name,
        risk_score=float(final_score),
        risk_level=severity,
        is_ransomware=bool(is_ransomware),
        mitre_technique=",".join(mitre),
        action=action,
        device_hostname=device_hostname,
        threat_reputation=threat_reputation,
        threat_intel=threat_details
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    # Update device record
    try:
        if device_hostname:
            d = db.query(Device).filter(Device.hostname == device_hostname).first()
            if d:
                d.last_seen = datetime.utcnow()
                d.risk_score = float(final_score)
                if severity == "Critical":
                    d.status = "AT_RISK"
                db.add(d)
                db.commit()
    except Exception:
        pass
    db.close()
    try:
        payload = json.dumps({"type": "alert", "data": alert_to_dict(alert)})
        if REDIS_ENABLED:
            try:
                redis_client.publish(CHANNEL_ALERTS, payload)
            except Exception:
                pass
        # Local broadcast for single instance/dev
        loop = asyncio.get_event_loop()
        loop.create_task(alert_ws.broadcast(payload))
    except RuntimeError:
        pass
    # Index to Elasticsearch if configured
    if es:
        try:
            doc = {
                "id": alert.id,
                "timestamp": alert.timestamp.isoformat(),
                "process_id": alert.process_id,
                "process_name": alert.process_name,
                "risk_score": alert.risk_score,
                "risk_level": alert.risk_level,
                "is_ransomware": alert.is_ransomware,
                "mitre_technique": alert.mitre_technique,
                "action": alert.action,
                "device_hostname": alert.device_hostname,
                "threat_reputation": alert.threat_reputation
            }
            es.index(index="ransomware-alerts", document=doc)
        except Exception:
            pass
    
    mitre_details = [{"id": t, "description": MITRE_MAP.get(t, "")} for t in mitre]
    return {
        "is_ransomware": bool(is_ransomware),
        "risk_score": float(final_score),
        "risk_level": severity,
        "mitre": mitre_details,
        "process_id": data.process_id,
        "action": action
    }

@app.get("/feature-importance")
def feature_importance(user=Depends(get_current_user)):
    return detector.get_feature_importance()

@app.get("/alerts")
def get_alerts(limit: int = 50, offset: int = 0, risk_level: Optional[str] = None, status: Optional[str] = None, from_ts: Optional[str] = None, to_ts: Optional[str] = None, search: Optional[str] = None, user=Depends(get_current_user)):
    db = SessionLocal()
    q = db.query(Alert)
    if risk_level:
        q = q.filter(Alert.risk_level == risk_level)
    if status:
        q = q.filter(Alert.status == status)
    if from_ts:
        try:
            t = time.strptime(from_ts, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            db.close()
            raise HTTPException(status_code=400, detail="invalid from_ts")
        from datetime import datetime as _dt
        q = q.filter(Alert.timestamp >= _dt.fromtimestamp(time.mktime(t)))
    if to_ts:
        try:
            t2 = time.strptime(to_ts, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            db.close()
            raise HTTPException(status_code=400, detail="invalid to_ts")
        from datetime import datetime as _dt
        q = q.filter(Alert.timestamp <= _dt.fromtimestamp(time.mktime(t2)))
    if search:
        if search.isdigit():
            q = q.filter((Alert.process_id == int(search)) | (Alert.process_name.ilike(f"%{search}%")))
        else:
            q = q.filter(Alert.process_name.ilike(f"%{search}%"))
    total = q.count()
    rows = q.order_by(Alert.timestamp.desc()).offset(offset).limit(limit).all()
    data = [alert_to_dict(a) for a in rows]
    db.close()
    return {"total": total, "items": data}

@app.get("/alerts/summary")
def alert_summary(user=Depends(get_current_user)):
    db = SessionLocal()
    rows = db.query(Alert).all()
    db.close()
    by_status = {}
    by_risk = {}
    for a in rows:
        by_status[a.status] = by_status.get(a.status, 0) + 1
        by_risk[a.risk_level] = by_risk.get(a.risk_level, 0) + 1
    return {"by_status": by_status, "by_risk": by_risk, "total": len(rows)}

@app.get("/alerts/filter")
def filter_alerts(status: Optional[str] = None, severity: Optional[str] = None, user=Depends(get_current_user)):
    db = SessionLocal()
    q = db.query(Alert)
    if status:
        q = q.filter(Alert.status == status)
    if severity:
        q = q.filter(Alert.risk_level == severity)
    rows = q.order_by(Alert.timestamp.desc()).all()
    data = [alert_to_dict(a) for a in rows]
    db.close()
    return data

@app.get("/alerts/{alert_id}")
def get_alert(alert_id: int, user=Depends(get_current_user)):
    db = SessionLocal()
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    db.close()
    if not a:
        raise HTTPException(status_code=404, detail="not found")
    return alert_to_dict(a)

@app.patch("/alerts/{alert_id}")
def update_alert(alert_id: int, payload: AlertUpdate, user=Depends(get_current_user)):
    db = SessionLocal()
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    if not a:
        db.close()
        raise HTTPException(status_code=404, detail="not found")
    if payload.status is not None:
        a.status = payload.status
    if payload.mitre_technique is not None:
        a.mitre_technique = payload.mitre_technique
    db.add(a)
    db.commit()
    db.refresh(a)
    result = alert_to_dict(a)
    db.close()
    return result

@app.post("/alerts/bulk-update")
def bulk_update(payload: BulkUpdate, user=Depends(get_current_user)):
    db = SessionLocal()
    q = db.query(Alert).filter(Alert.id.in_(payload.ids))
    rows = q.all()
    for a in rows:
        a.status = payload.status
        db.add(a)
    db.commit()
    updated = len(rows)
    db.close()
    return {"updated": updated}

# WebSocket Manager
@app.delete("/alerts/{alert_id}")
def delete_alert(alert_id: int, user=Depends(require_role("ADMIN"))):
    db = SessionLocal()
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    if not a:
        db.close()
        raise HTTPException(status_code=404, detail="not found")
    db.delete(a)
    db.commit()
    db.close()
    return {"deleted": True}

@app.post("/admin/promote")
def promote(payload: PromoteRequest, secret: Optional[str] = Header(None, alias="X-Admin-Secret"), user=Depends(get_current_user)):
    expected = os.getenv("PROMOTION_SECRET")
    if expected and secret != expected and user.get("role") != "ADMIN":
        raise HTTPException(status_code=403, detail="Forbidden")
    db = SessionLocal()
    u = db.query(User).filter(User.username == payload.username).first()
    if not u:
        db.close()
        raise HTTPException(status_code=404, detail="User not found")
    u.role = payload.role.upper()
    db.add(u)
    db.commit()
    db.refresh(u)
    db.close()
    return {"username": u.username, "role": u.role}

@app.put("/alerts/{alert_id}/status")
def update_status(alert_id: int, new_status: str, user=Depends(get_current_user)):
    db = SessionLocal()
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    if not a:
        db.close()
        raise HTTPException(status_code=404, detail="Alert not found")
    a.status = new_status
    db.add(a)
    db.commit()
    db.close()
    return {"message": "Status updated"}

@app.put("/alerts/{alert_id}/assign")
def assign_alert(alert_id: int, analyst: str, user=Depends(get_current_user)):
    db = SessionLocal()
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    if not a:
        db.close()
        raise HTTPException(status_code=404, detail="Alert not found")
    a.assigned_to = analyst
    db.add(a)
    db.commit()
    db.close()
    return {"message": "Alert assigned"}

@app.put("/alerts/{alert_id}/notes")
def add_notes(alert_id: int, note: str, user=Depends(get_current_user)):
    db = SessionLocal()
    a = db.query(Alert).filter(Alert.id == alert_id).first()
    if not a:
        db.close()
        raise HTTPException(status_code=404, detail="Alert not found")
    a.notes = note
    db.add(a)
    db.commit()
    db.close()
    return {"message": "Notes updated"}

@app.post("/dataset/validate")
def validate_dataset(path: str, user=Depends(require_role("ADMIN"))):
    if not os.path.exists(path):
        raise HTTPException(status_code=400, detail="dataset path invalid")
    # basic validation logic
    try:
        df = pd.read_csv(path)
        valid = all(col in df.columns for col in ['file_entropy', 'file_mod_rate', 'label'])
        return {"valid": valid, "columns": list(df.columns), "samples": len(df)}
    except Exception:
        raise HTTPException(status_code=400, detail="failed to validate CSV")

@app.post("/dataset/clean")
def clean_dataset(path: str, user=Depends(require_role("ADMIN"))):
    if not os.path.exists(path):
        raise HTTPException(status_code=400, detail="dataset path invalid")
    try:
        df = pd.read_csv(path)
        df = df.dropna().drop_duplicates()
        new_path = path.replace(".csv", "_cleaned.csv")
        df.to_csv(new_path, index=False)
        return {"cleaned_path": new_path, "samples_removed": len(pd.read_csv(path)) - len(df)}
    except Exception:
        raise HTTPException(status_code=400, detail="failed to clean CSV")

@app.post("/dataset/balance")
def balance_dataset(path: str, user=Depends(require_role("ADMIN"))):
    if not os.path.exists(path):
        raise HTTPException(status_code=400, detail="dataset path invalid")
    try:
        df = pd.read_csv(path)
        if 'label' not in df.columns:
            raise HTTPException(status_code=400, detail="label column missing")
        minority = df[df.label == 1]
        majority = df[df.label == 0]
        if len(minority) == 0 or len(majority) == 0:
            return {"message": "Already balanced or single class", "path": path}
        balanced_df = pd.concat([majority, minority.sample(len(majority), replace=True)])
        new_path = path.replace(".csv", "_balanced.csv")
        balanced_df.to_csv(new_path, index=False)
        return {"balanced_path": new_path, "new_total": len(balanced_df)}
    except Exception:
        raise HTTPException(status_code=400, detail="failed to balance CSV")

@app.post("/dataset/synthetic")
def generate_synthetic(path: str, count: int = 100, user=Depends(require_role("ADMIN"))):
    if not os.path.exists(path):
        raise HTTPException(status_code=400, detail="dataset path invalid")
    try:
        df = pd.read_csv(path)
        # very simple synthetic generation by jittering existing data
        synthetic = df.sample(count, replace=True).copy()
        for col in synthetic.select_dtypes(include=['float64', 'int64']).columns:
            if col != 'label':
                synthetic[col] = synthetic[col] * (1 + (random.random() - 0.5) * 0.1)
        new_path = path.replace(".csv", "_synthetic.csv")
        synthetic.to_csv(new_path, index=False)
        return {"synthetic_path": new_path, "count": count}
    except Exception:
        raise HTTPException(status_code=400, detail="failed to generate synthetic data")

@app.post("/incidents/{incident_id}/false-positive")
def mark_false_positive(incident_id: int, user=Depends(require_role("ADMIN"))):
    db = SessionLocal()
    try:
        inc = db.query(Incident).filter(Incident.id == incident_id).first()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        inc.status = "RESOLVED"
        inc.severity = "Low"
        # Add to notes
        note = f"Marked as False Positive by {user.get('sub')} at {datetime.utcnow().isoformat()}"
        inc.snapshot = json.dumps({"note": note, "original_snapshot": json.loads(inc.snapshot or "{}")})
        db.add(inc)
        db.commit()
        return {"id": incident_id, "status": "RESOLVED"}
    finally:
        db.close()

@app.websocket("/ws/monitor")
async def websocket_endpoint(websocket: WebSocket):
    token = websocket.query_params.get("token")
    allow_anon = os.getenv("ALLOW_ANONYMOUS_WS", "true").lower() in {"1", "true", "yes"}
    if not token and not allow_anon:
        await websocket.close()
        return
    if token:
        try:
            decode_token(token)
        except Exception:
            if not allow_anon:
                await websocket.close()
                return
    await manager.connect(websocket)
    try:
        while True:
            # Simulate real-time log ingestion and analysis
            # In a real scenario, this would consume from a Kafka topic or log stream
            await asyncio.sleep(2) 
            
            # Generate dummy live data
            is_attack = random.random() > 0.8 # 20% chance of attack simulation
            
            if is_attack:
                data = {
                    "timestamp": time.strftime("%H:%M:%S"),
                    "process_id": random.randint(1000, 9999),
                    "process_name": "unknown.exe",
                    "file_entropy": random.uniform(7.0, 8.0),
                    "file_mod_rate": random.uniform(50, 200),
                    "crypto_api_usage": random.randint(10, 50),
                    "shadow_copy_del": 1,
                    "registry_persistence": 1,
                    "process_anomaly_score": random.uniform(0.8, 1.0)
                }
            else:
                data = {
                    "timestamp": time.strftime("%H:%M:%S"),
                    "process_id": random.randint(1000, 9999),
                    "process_name": "explorer.exe",
                    "file_entropy": random.uniform(3.0, 5.0),
                    "file_mod_rate": random.uniform(0, 10),
                    "crypto_api_usage": 0,
                    "shadow_copy_del": 0,
                    "registry_persistence": 0,
                    "process_anomaly_score": random.uniform(0.0, 0.3)
                }
            
            # Analyze (Hybrid)
            is_rw, prob, _ = detector.predict({
                'file_entropy': data['file_entropy'],
                'file_mod_rate': data['file_mod_rate'],
                'crypto_api_usage': data['crypto_api_usage'],
                'shadow_copy_del': data['shadow_copy_del'],
                'registry_persistence': data['registry_persistence'],
                'process_anomaly_score': data['process_anomaly_score']
            })
            final_score, severity, mitre = hybrid_detection(prob, {
                'file_entropy': data['file_entropy'],
                'file_mod_rate': data['file_mod_rate'],
                'crypto_api_usage': data['crypto_api_usage'],
                'shadow_copy_del': data['shadow_copy_del'],
                'registry_persistence': data['registry_persistence'],
                'process_anomaly_score': data['process_anomaly_score']
            })
            mitre_details = [{"id": t, "description": MITRE_MAP.get(t, "")} for t in mitre]
            result = {
                "log": data,
                "analysis": {
                    "is_ransomware": bool(is_rw),
                    "risk_score": float(final_score),
                    "risk_level": severity,
                    "mitre": mitre_details
                }
            }
            await websocket.send_text(json.dumps(result))
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.websocket("/ws/alerts")
async def alerts_ws(websocket: WebSocket):
    token = websocket.query_params.get("token")
    allow_anon = os.getenv("ALLOW_ANONYMOUS_WS", "true").lower() in {"1", "true", "yes"}
    if not token and not allow_anon:
        await websocket.close()
        return
    if token:
        try:
            decode_token(token)
        except Exception:
            if not allow_anon:
                await websocket.close()
                return
    await alert_ws.connect(websocket)
    try:
        while True:
            await asyncio.sleep(60)
    except WebSocketDisconnect:
        alert_ws.disconnect(websocket)
