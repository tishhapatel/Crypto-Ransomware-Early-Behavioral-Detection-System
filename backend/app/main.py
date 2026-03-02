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

from app.ml_engine import RansomwareDetector
from app.detection_engine import hybrid_detection, escalation_policy, two_stage_decision
from app.static_analysis import analyze_file as static_analyze
from app.fusion import fuse_scores
from app.train import train_from_dataframe
from app.drift import ks_drift_test, compute_feature_distributions, save_baseline
from app.response_engine import kill_process, suspend_process, isolate_machine
from app.monitor import BehaviorMonitor
from app.psi import psi as psi_calc
from app.mitre import MITRE_MAP
from sqlalchemy import text
from app.database import engine, SessionLocal
from app.models import Base, Alert, User, Device, Event, Incident, Prediction, DriftStatus, ModelMeta
from app.auth import hash_password, verify_password, create_access_token, decode_token
from loguru import logger
try:
    from prometheus_client import Counter, generate_latest, CONTENT_TYPE_LATEST
    predictions_total = Counter("predictions_total", "Total predictions")
except Exception:
    predictions_total = None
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

app = FastAPI(title="Ransomware Detection System API")
logger.add("app.log", rotation="10 MB")

# CORS
allowed_origins_env = os.getenv("ALLOWED_ORIGINS")
if allowed_origins_env:
    origins = [o.strip() for o in allowed_origins_env.split(",") if o.strip()]
else:
    origins = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:5174", "http://127.0.0.1:5174", "http://localhost", "http://127.0.0.1"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize ML Engine
detector = RansomwareDetector()
MONITORS: dict[str, BehaviorMonitor] = {}
FUSION_WEIGHTS = {"ensemble": 0.6, "static": 0.25, "anomaly": 0.15}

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
        self.active_connections.remove(websocket)
    async def broadcast(self, message: str):
        for connection in self.active_connections:
            await connection.send_text(message)
manager = ConnectionManager()
class AlertWSManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
    async def broadcast(self, message: str):
        for connection in self.active_connections:
            await connection.send_text(message)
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
def read_root():
    return {"status": "System Active", "module": "Ransomware Detection"}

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
    try:
        with engine.connect() as conn:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN action VARCHAR"))
            conn.execute(text("ALTER TABLE alerts ADD COLUMN assigned_to VARCHAR"))
            conn.execute(text("ALTER TABLE alerts ADD COLUMN notes TEXT"))
            conn.execute(text("ALTER TABLE alerts ADD COLUMN device_hostname VARCHAR"))
            conn.execute(text("ALTER TABLE alerts ADD COLUMN threat_reputation FLOAT"))
            conn.execute(text("ALTER TABLE alerts ADD COLUMN threat_intel TEXT"))
    except Exception:
        pass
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
        items.append({
            "hostname": d.hostname,
            "ip_address": d.ip_address,
            "os_type": d.os_type,
            "risk_score": d.risk_score,
            "status": d.status,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None
        })
    db.close()
    return {"items": items, "total": len(items)}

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

@app.get("/health")
def health():
    ml_loaded = detector.model is not None
    db_ok = True
    try:
        db = SessionLocal()
        db.execute(text("SELECT 1"))
        db.close()
    except Exception:
        db_ok = False
    return {"status": "healthy" if ml_loaded and db_ok else "degraded", "ml_loaded": ml_loaded, "database": "connected" if db_ok else "error"}

@app.get("/metrics")
def metrics():
    if predictions_total is None:
        raise HTTPException(status_code=503, detail="metrics unavailable")
    data = generate_latest()
    return Response(content=data, media_type=CONTENT_TYPE_LATEST)

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.post("/upload_dataset")
def upload_dataset(file: UploadFile = File(...), user=Depends(get_current_user)):
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV supported")
    path = os.path.join(UPLOAD_DIR, f"{int(time.time())}_{file.filename}")
    data = file.file.read()
    with open(path, "wb") as f:
        f.write(data)
    return {"path": path}

@app.post("/train")
def train(req: TrainRequest, user=Depends(require_role("ADMIN"))):
    if not req.path or not os.path.exists(req.path):
        raise HTTPException(status_code=400, detail="dataset path invalid")
    try:
        df = pd.read_csv(req.path)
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
    fused, decision = fuse_scores(prob, static_score, float(beh.get("anomaly_score", 0.0)), weights=FUSION_WEIGHTS)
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
            if payload.pid:
                ok, msg = kill_process(int(payload.pid))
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
            if payload.pid:
                ok, msg = suspend_process(int(payload.pid))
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
    except Exception:
        inc = None
    finally:
        db.close()
    root_pid = inc.pid if inc else 1
    root_name = inc.process_name if inc and inc.process_name else "explorer.exe"
    # simple synthetic chain with one malicious child
    nodes = [
        {"id": int(root_pid) if root_pid else 1, "name": root_name, "risk": 0.2, "cpu": round(random.random()*5,2), "writes": random.randint(1,10), "entropy": round(random.random()*4+2,2)},
        {"id": (int(root_pid) if root_pid else 1)+1, "name": (inc.process_name or "malware.exe") if inc else "malware.exe", "risk": 0.92, "cpu": round(random.random()*35+5,2), "writes": random.randint(50,200), "entropy": round(random.random()*2+6,2)}
    ]
    links = [{"source": nodes[0]["id"], "target": nodes[1]["id"], "type": "spawn"}]
    # add a couple of siblings
    for i in range(2, 4):
        nid = (int(root_pid) if root_pid else 1) + i
        nodes.append({"id": nid, "name": f"helper{i}.exe", "risk": 0.45, "cpu": round(random.random()*10,2), "writes": random.randint(5,20), "entropy": round(random.random()*3+3,2)})
        links.append({"source": nodes[1]["id"], "target": nid, "type": "spawn"})
    return {"nodes": nodes, "links": links}

@app.get("/mitre_mapping/{incident_id}")
def mitre_mapping(incident_id: int, user=Depends(get_current_user)):
    # heuristic mapping using existing MITRE_MAP names
    items = [
        {"id": "T1486", "name": MITRE_MAP.get("T1486","Data Encrypted for Impact"), "level": "confirmed"},
        {"id": "T1490", "name": MITRE_MAP.get("T1490","Inhibit System Recovery"), "level": "confirmed"},
        {"id": "T1070", "name": "Indicator Removal", "level": "suspected"},
        {"id": "T1059", "name": MITRE_MAP.get("T1059","Command and Scripting Interpreter"), "level": "suspected"},
    ]
    return {"items": items}

@app.get("/attack_replay/{incident_id}")
def attack_replay(incident_id: int, points: int = 60, user=Depends(get_current_user)):
    now = int(time.time())
    data = []
    for i in range(points):
        t = (now + i) * 1000
        risk = min(1.0, i/points + (0.3 if i > points//2 else 0.0))
        data.append({"timestamp": t, "risk": round(risk, 3), "entropy": round(min(1.0, i/points),3), "mods": round(min(1.0, i/(points*0.75)),3)})
    return data

@app.get("/directory_activity")
def directory_activity(user=Depends(get_current_user)):
    # lightweight synthetic counts to drive UI
    base = {
        "C:/Users/Documents": random.randint(80, 180),
        "C:/Users/Downloads": random.randint(20, 120),
        "C:/Users/Pictures": random.randint(10, 60),
        "C:/Users/Desktop": random.randint(5, 40),
    }
    return base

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
    m = BehaviorMonitor(path)
    MONITORS[path] = m
    m.start()
    return {"started": True, "path": path}

@app.post("/monitor/stop")
def monitor_stop(path: str, user=Depends(require_role("ADMIN"))):
    m = MONITORS.get(path)
    if not m:
        raise HTTPException(status_code=404, detail="not found")
    m.stop()
    del MONITORS[path]
    return {"stopped": True, "path": path}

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

@app.websocket("/ws/monitor")
async def websocket_endpoint(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if not token:
        await websocket.close()
        return
    try:
        decode_token(token)
    except Exception:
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
    if not token:
        await websocket.close()
        return
    try:
        decode_token(token)
    except Exception:
        await websocket.close()
        return
    await alert_ws.connect(websocket)
    try:
        while True:
            await asyncio.sleep(60)
    except WebSocketDisconnect:
        alert_ws.disconnect(websocket)
