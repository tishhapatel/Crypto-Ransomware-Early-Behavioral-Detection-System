import os
import json
import joblib
import uuid
from datetime import datetime
from typing import Tuple, Dict
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, StratifiedKFold, GridSearchCV
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, brier_score_loss, confusion_matrix
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline as ImbPipeline
from loguru import logger
from app.database import SessionLocal
from app.models import ModelMeta, Metric

MODELS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models")
os.makedirs(MODELS_DIR, exist_ok=True)

def _new_version(db) -> str:
    rows = db.query(ModelMeta).all()
    if not rows:
        return "1.0.0"
    def ver_to_tuple(v):
        try:
            parts = [int(x) for x in v.split(".")]
            return tuple(parts + [0] * (3 - len(parts)))
        except Exception:
            return (0, 0, 0)
    last = max(rows, key=lambda r: ver_to_tuple(r.version))
    a, b, c = ver_to_tuple(last.version)
    return f"{a}.{b}.{c+1}"

def _metrics(y_true, y_prob, y_pred) -> Dict[str, float]:
    m = {}
    m["accuracy"] = float(accuracy_score(y_true, y_pred))
    m["precision"] = float(precision_score(y_true, y_pred))
    m["recall"] = float(recall_score(y_true, y_pred))
    m["f1"] = float(f1_score(y_true, y_pred))
    try:
        m["roc_auc"] = float(roc_auc_score(y_true, y_prob))
    except Exception:
        m["roc_auc"] = float("nan")
    try:
        m["brier"] = float(brier_score_loss(y_true, y_prob))
    except Exception:
        m["brier"] = float("nan")
    cm = confusion_matrix(y_true, y_pred).tolist()
    m["confusion_matrix"] = cm
    return m

def train_from_dataframe(df: pd.DataFrame, target_col: str = "label") -> Tuple[str, Dict]:
    assert target_col in df.columns, f"target column '{target_col}' not found"
    X = df.drop(columns=[target_col])
    y = df[target_col].astype(int).values
    X_train, X_test, y_train, y_test = train_test_split(X, y, stratify=y, test_size=0.2, random_state=42)

    rf = RandomForestClassifier(n_estimators=200, max_depth=None, random_state=42, n_jobs=-1, class_weight="balanced_subsample")
    xgb = XGBClassifier(
        n_estimators=300, max_depth=5, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8, eval_metric="logloss",
        tree_method="hist", random_state=42
    )
    base_pipeline = ImbPipeline(steps=[
        ("smote", SMOTE(random_state=42)),
        ("scaler", StandardScaler(with_mean=False)),
        ("clf", rf),
    ])
    param_grid = {
        "clf": [rf, xgb],
        "clf__n_estimators": [200, 400] if isinstance(rf, RandomForestClassifier) else [300],
    }
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    grid = GridSearchCV(base_pipeline, param_grid={"clf": [rf, xgb]}, scoring="f1", cv=cv, n_jobs=-1, refit=True, verbose=0)
    grid.fit(X_train, y_train)
    best = grid.best_estimator_
    calibrated = CalibratedClassifierCV(best, cv=5, method="sigmoid")
    calibrated.fit(X_train, y_train)
    prob = calibrated.predict_proba(X_test)[:, 1]
    pred = (prob >= 0.5).astype(int)
    m = _metrics(y_test, prob, pred)
    version_meta = {}
    db = SessionLocal()
    try:
        version = _new_version(db)
        model_path = os.path.join(MODELS_DIR, f"ransomware_model_{version}.pkl")
        joblib.dump(calibrated, model_path)
        version_meta = {
            "version": version,
            "path": model_path,
            "hyperparams": {},
            "metrics": m,
            "created_at": datetime.utcnow().isoformat()
        }
        rec = ModelMeta(version=version, path=model_path, scaler_path=None, hyperparams=json.dumps({}), metrics=json.dumps(m))
        db.add(rec)
        # store headline metrics
        for k in ["accuracy", "precision", "recall", "f1", "roc_auc", "brier"]:
            db.add(Metric(name=k, value=float(m.get(k, float("nan"))), labels=json.dumps({"model_version": version})))
        db.commit()
    finally:
        db.close()
    logger.info(f"Trained model v{version_meta['version']} saved to {version_meta['path']}")
    return version_meta["path"], version_meta

