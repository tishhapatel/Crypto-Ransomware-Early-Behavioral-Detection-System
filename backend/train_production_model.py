"""
Production-Grade EMBER 2024 LightGBM Malware Classifier
========================================================
Trains on the full EMBER 2024 dataset (708K+ real PE samples, 2568 features).
Produces `lgbm_malware_model.pkl` for the ransomware detection backend.
Memory-efficient version for large memory-mapped arrays.
"""

import os
import sys
import json
import time
import logging
import shutil
import numpy as np
import joblib
import lightgbm as lgb
import gc
from sklearn.metrics import (
    accuracy_score, roc_auc_score, f1_score,
    precision_score, recall_score, classification_report,
    confusion_matrix,
)

# ── Paths ──────────────────────────────────────────────────────
DATASET_PATH  = os.getenv("EMBER_BASE_DIR", r"C:\Users\SAHIL\Downloads\datset1")
THREMBER_SRC  = os.path.join(DATASET_PATH, "EMBER2024", "src")
BACKEND_DIR   = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR    = os.path.join(BACKEND_DIR, "models")
OUTPUT_MODEL  = os.path.join(MODELS_DIR, "lgbm_malware_model.pkl")
OUTPUT_META   = os.path.join(MODELS_DIR, "lgbm_malware_model_meta.json")

ROOT_MODEL    = os.path.join(os.path.dirname(BACKEND_DIR), "lgbm_malware_model.pkl")

os.makedirs(MODELS_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
)
log = logging.getLogger("ember_train")

# ── Dataset ────────────────────────────────────────────────────
def load_dataset():
    if THREMBER_SRC not in sys.path:
        sys.path.insert(0, THREMBER_SRC)

    import thrember  # noqa: E402

    log.info("Loading EMBER training set from %s …", DATASET_PATH)
    t0 = time.time()
    X_train, y_train = thrember.read_vectorized_features(DATASET_PATH, subset="train")
    log.info("  Train loaded in %.1fs — shape %s", time.time() - t0, X_train.shape)

    t0 = time.time()
    X_test, y_test = thrember.read_vectorized_features(DATASET_PATH, subset="test")
    log.info("  Test loaded in %.1fs — shape %s", time.time() - t0, X_test.shape)

    return X_train, y_train, X_test, y_test

# ── Training ───────────────────────────────────────────────────
def train(X_train, y_train):
    log.info("Preparing LightGBM datasets (memory-efficient) …")
    
    # Identify indices of labelled data (-1 = unlabelled/background)
    train_idx = np.where(y_train != -1)[0]
    
    # We pass the indices to the Dataset constructor to slice the data efficiently
    # inside LightGBM's C++ core, avoiding a 7GB RAM python copy duplicate.
    train_data = lgb.Dataset(
        data=X_train,
        label=y_train,
        free_raw_data=False
    ).subset(train_idx)
    
    log.info("Training LightGBM on %d labelled samples …", len(train_idx))

    params = {
        "objective": "binary",
        "n_estimators": 1500,
        "num_leaves": 256,
        "max_depth": -1,
        "learning_rate": 0.03,
        "min_child_samples": 50,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
        "reg_alpha": 0.1,
        "reg_lambda": 1.0,
        "n_jobs": -1,
        "random_state": 42,
        "verbose": -1,
    }

    t0 = time.time()
    model = lgb.train(
        params,
        train_data,
        valid_sets=[train_data],
        callbacks=[lgb.log_evaluation(period=300)],
    )
    elapsed = time.time() - t0
    log.info("Training completed in %.1fs", elapsed)

    # Free memory
    del train_data
    gc.collect()

    return model, elapsed

# ── Evaluation ─────────────────────────────────────────────────
def evaluate(model, X_test, y_test):
    test_idx = np.where(y_test != -1)[0]
    log.info("Evaluating on %d test samples …", len(test_idx))
    
    # Evaluate in batches if memory is tight, but 360K float32 is ~1.4GB, ok for memory
    try:
        y_prob = model.predict(X_test[test_idx])
    except MemoryError:
        log.warning("MemoryError during batched predict, predicting in loop...")
        y_prob = np.zeros(len(test_idx), dtype=np.float32)
        batch_size = 50000
        for i in range(0, len(test_idx), batch_size):
            batch_slice = test_idx[i:i+batch_size]
            y_prob[i:i+batch_size] = model.predict(X_test[batch_slice])

    y_pred = (y_prob >= 0.5).astype(int)
    y_test_filtered = y_test[test_idx].astype(int)
    
    metrics = {
        "accuracy":  float(accuracy_score(y_test_filtered, y_pred)),
        "roc_auc":   float(roc_auc_score(y_test_filtered, y_prob)),
        "f1":        float(f1_score(y_test_filtered, y_pred)),
        "precision": float(precision_score(y_test_filtered, y_pred)),
        "recall":    float(recall_score(y_test_filtered, y_pred)),
        "confusion_matrix": confusion_matrix(y_test_filtered, y_pred).tolist(),
        "test_samples": int(len(test_idx)),
        "train_samples": 708788,
    }

    print("\n" + "=" * 60)
    print("  EMBER 2024 — Production Model Evaluation")
    print("=" * 60)
    print(f"  Accuracy  : {metrics['accuracy']:.4f}")
    print(f"  ROC-AUC   : {metrics['roc_auc']:.4f}")
    print(f"  F1-Score  : {metrics['f1']:.4f}")
    print(f"  Precision : {metrics['precision']:.4f}")
    print(f"  Recall    : {metrics['recall']:.4f}")
    print()
    print(classification_report(y_test_filtered, y_pred, target_names=["Benign", "Malware"]))
    print("=" * 60)

    return metrics

# ── Save ───────────────────────────────────────────────────────
def save(model, metrics, train_time, n_train):
    log.info("Saving model to %s", OUTPUT_MODEL)
    joblib.dump(model, OUTPUT_MODEL)

    try:
        shutil.copy2(OUTPUT_MODEL, ROOT_MODEL)
        log.info("Copied model to %s", ROOT_MODEL)
    except Exception as e:
        log.warning("Could not copy to root: %s", e)

    metrics["train_samples"] = int(n_train)
    meta = {
        "model_type": "LGBMClassifier",
        "dataset": "EMBER 2024",
        "features": 2568,
        "train_samples": int(n_train),
        "test_samples": metrics["test_samples"],
        "training_time_seconds": round(train_time, 1),
        "metrics": metrics,
        "hyperparameters": {
            "n_estimators": 1500,
            "num_leaves": 256,
            "learning_rate": 0.03,
            "min_child_samples": 50,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
            "reg_alpha": 0.1,
            "reg_lambda": 1.0,
        },
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    with open(OUTPUT_META, "w") as f:
        json.dump(meta, f, indent=2)
    log.info("Metadata saved to %s", OUTPUT_META)

    return meta

# ── Main ───────────────────────────────────────────────────────
def main():
    X_train, y_train, X_test, y_test = load_dataset()
    model, train_time = train(X_train, y_train)
    metrics = evaluate(model, X_test, y_test)
    
    # Identify labelled samples from train to pass proper n_train
    train_idx = np.where(y_train != -1)[0]
    meta = save(model, metrics, train_time, len(train_idx))

    print(f"\n✓ Model saved to: {OUTPUT_MODEL}")
    print(f"✓ Metadata saved to: {OUTPUT_META}")
    print(f"✓ Training time: {train_time:.1f}s")
    print(f"✓ ROC-AUC: {metrics['roc_auc']:.4f}")

if __name__ == "__main__":
    main()
