import argparse
import os
from dataclasses import dataclass
from typing import Dict, Tuple

import joblib
import numpy as np
import pandas as pd
from loguru import logger
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier


DATASET_DEFAULT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "dataset",
    "ransomwaredataset2016-main",
    "RansomwareData.csv",
)


@dataclass
class Dataset2016Spec:
    """Sgandurra et al. 2016 dynamic-analysis dataset layout (no header)."""

    id_col: int = 0
    ransomware_col: int = 1  # 1=ransomware, 0=goodware
    family_col: int = 2      # multi-class family id (0=goodware)
    feature_start_col: int = 3


def load_ransomwaredataset2016(path: str, spec: Dataset2016Spec) -> Tuple[np.ndarray, np.ndarray]:
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dataset not found at: {path}")

    logger.info(f"Loading dataset: {path}")
    df = pd.read_csv(path, header=None, low_memory=False)

    if df.shape[1] <= spec.feature_start_col:
        raise ValueError(f"Unexpected shape {df.shape}; not enough columns for features.")

    y = df.iloc[:, spec.ransomware_col].astype(int).to_numpy()
    X = df.iloc[:, spec.feature_start_col:].to_numpy(dtype=np.float32, copy=False)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    return X, y


def train_models(X_train: np.ndarray, y_train: np.ndarray):
    # Two baselines: linear (fast) and boosted trees (strong).
    lr = Pipeline(
        steps=[
            ("scaler", StandardScaler(with_mean=False)),
            ("clf", LogisticRegression(max_iter=2000, n_jobs=-1)),
        ]
    )

    xgb = XGBClassifier(
        n_estimators=400,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.9,
        colsample_bytree=0.6,
        reg_lambda=1.0,
        tree_method="hist",
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )

    logger.info("Fitting LogisticRegression baseline…")
    lr.fit(X_train, y_train)
    logger.info("Fitting XGBoost model…")
    xgb.fit(X_train, y_train)
    return {"logreg": lr, "xgb": xgb}


def evaluate(model, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, float]:
    if hasattr(model, "predict_proba"):
        prob = model.predict_proba(X_test)[:, 1]
    else:
        # fallback
        pred = model.predict(X_test)
        prob = pred.astype(float)

    pred = (prob >= 0.5).astype(int)
    return {
        "accuracy": float(accuracy_score(y_test, pred)),
        "precision": float(precision_score(y_test, pred, zero_division=0)),
        "recall": float(recall_score(y_test, pred, zero_division=0)),
        "f1": float(f1_score(y_test, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, prob)),
    }


def main():
    ap = argparse.ArgumentParser(description="Train models on the 2016 ransomware dataset (included).")
    ap.add_argument("--data", default=DATASET_DEFAULT, help="Path to RansomwareData.csv (headerless).")
    ap.add_argument("--out-dir", default=os.path.join(os.path.dirname(__file__), "models"), help="Output directory.")
    args = ap.parse_args()

    spec = Dataset2016Spec()
    X, y = load_ransomwaredataset2016(args.data, spec)
    logger.info(f"Loaded X={X.shape} y={y.shape} (ransomware={int(y.sum())}, goodware={int((y==0).sum())})")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    models = train_models(X_train, y_train)

    results = {}
    for name, model in models.items():
        m = evaluate(model, X_test, y_test)
        results[name] = m
        logger.info(f"{name} metrics: {m}")

    # Pick best by F1 (ties break by roc_auc)
    best_name = max(results.keys(), key=lambda k: (results[k]["f1"], results[k]["roc_auc"]))
    best_model = models[best_name]
    logger.success(f"Best model: {best_name} (f1={results[best_name]['f1']:.4f}, roc_auc={results[best_name]['roc_auc']:.4f})")

    os.makedirs(args.out_dir, exist_ok=True)
    out_path = os.path.join(args.out_dir, f"ransomwaredataset2016_{best_name}.joblib")
    joblib.dump(
        {"model": best_model, "spec": spec, "feature_start_col": spec.feature_start_col},
        out_path,
    )
    logger.success(f"Saved model bundle to: {out_path}")

    # Print a compact report for reproducibility
    if hasattr(best_model, "predict_proba"):
        prob = best_model.predict_proba(X_test)[:, 1]
        pred = (prob >= 0.5).astype(int)
        print("\n===== Classification report (best model) =====")
        print(classification_report(y_test, pred, target_names=["Goodware", "Ransomware"], zero_division=0))


if __name__ == "__main__":
    main()
