import argparse
import os
from typing import Tuple

import joblib
import numpy as np
import pandas as pd
from loguru import logger
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier


FEATURE_ORDER = [
    "file_entropy",
    "file_mod_rate",
    "crypto_api_usage",
    "shadow_copy_del",
    "registry_persistence",
    "process_anomaly_score",
]


def make_synthetic_dataset(n: int, seed: int = 42) -> Tuple[pd.DataFrame, np.ndarray]:
    """
    Create a synthetic dataset aligned to the FastAPI /predict input schema.

    This project repository does not include the original 6-feature training CSVs
    (`fasttext-trainmodel.csv` / `fasttext-testmodel.csv`), so we generate a
    reproducible dataset that reflects typical ransomware vs benign ranges.
    """
    rng = np.random.default_rng(seed)

    # Benign baseline
    benign = int(n * 0.65)
    ransom = n - benign

    def clip(a, lo, hi):
        return np.clip(a, lo, hi)

    # Benign samples
    b_entropy = clip(rng.normal(4.2, 0.7, benign), 0.0, 8.0)
    b_mod = clip(rng.gamma(1.2, 2.0, benign), 0.0, 40.0)
    b_crypto = clip(rng.gamma(1.0, 0.8, benign), 0.0, 20.0)
    b_shadow = rng.binomial(1, 0.02, benign)
    b_reg = rng.binomial(1, 0.05, benign)
    b_anom = clip(rng.normal(5.0, 6.0, benign), 0.0, 100.0)

    # Ransomware-like samples
    r_entropy = clip(rng.normal(7.6, 0.3, ransom), 0.0, 8.0)
    r_mod = clip(rng.normal(140.0, 60.0, ransom), 0.0, 400.0)
    r_crypto = clip(rng.normal(220.0, 120.0, ransom), 0.0, 600.0)
    r_shadow = rng.binomial(1, 0.75, ransom)
    r_reg = clip(rng.poisson(1.2, ransom), 0, 3)
    r_anom = clip(rng.normal(70.0, 18.0, ransom), 0.0, 100.0)

    X = pd.DataFrame(
        {
            "file_entropy": np.concatenate([b_entropy, r_entropy]),
            "file_mod_rate": np.concatenate([b_mod, r_mod]),
            "crypto_api_usage": np.concatenate([b_crypto, r_crypto]),
            "shadow_copy_del": np.concatenate([b_shadow, r_shadow]),
            "registry_persistence": np.concatenate([b_reg, r_reg]),
            "process_anomaly_score": np.concatenate([b_anom, r_anom]),
        }
    )

    y = np.concatenate([np.zeros(benign, dtype=int), np.ones(ransom, dtype=int)])

    # Add mild noise / overlap (avoid a too-perfect model)
    noise = rng.normal(0.0, 0.15, size=(n, len(FEATURE_ORDER)))
    X[FEATURE_ORDER] = X[FEATURE_ORDER].to_numpy() * (1.0 + noise)
    X["file_entropy"] = clip(X["file_entropy"].to_numpy(), 0.0, 8.0)
    X["file_mod_rate"] = clip(X["file_mod_rate"].to_numpy(), 0.0, 500.0)
    X["crypto_api_usage"] = clip(X["crypto_api_usage"].to_numpy(), 0.0, 800.0)
    X["process_anomaly_score"] = clip(X["process_anomaly_score"].to_numpy(), 0.0, 100.0)
    X["shadow_copy_del"] = (X["shadow_copy_del"] > 0.5).astype(int)
    X["registry_persistence"] = clip(np.rint(X["registry_persistence"]), 0, 3).astype(int)

    return X[FEATURE_ORDER], y


def main():
    ap = argparse.ArgumentParser(description="Train demo behavioral model for /predict (6 features).")
    ap.add_argument("--n", type=int, default=5000, help="Number of synthetic samples.")
    ap.add_argument("--out", default=None, help="Output model path (defaults to backend/models/ransomware_model.pkl).")
    args = ap.parse_args()

    backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_out = os.path.join(backend_dir, "models", "ransomware_model.pkl")
    out_path = args.out or default_out
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    X, y = make_synthetic_dataset(args.n)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    base = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "clf",
                XGBClassifier(
                    n_estimators=400,
                    max_depth=5,
                    learning_rate=0.05,
                    subsample=0.9,
                    colsample_bytree=0.9,
                    reg_lambda=1.0,
                    tree_method="hist",
                    eval_metric="logloss",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    logger.info("Training base model…")
    base.fit(X_train, y_train)
    logger.info("Calibrating probabilities…")
    calibrated = CalibratedClassifierCV(base, cv=3, method="sigmoid")
    calibrated.fit(X_train, y_train)

    prob = calibrated.predict_proba(X_test)[:, 1]
    pred = (prob >= 0.5).astype(int)
    auc = roc_auc_score(y_test, prob)

    print("\n===== Demo Behavioral Model Evaluation =====")
    print(f"ROC-AUC: {auc:.4f}")
    print(classification_report(y_test, pred, target_names=["Benign", "Ransomware"], zero_division=0))

    joblib.dump(calibrated, out_path)
    logger.success(f"Saved /predict model to: {out_path}")


if __name__ == "__main__":
    main()

