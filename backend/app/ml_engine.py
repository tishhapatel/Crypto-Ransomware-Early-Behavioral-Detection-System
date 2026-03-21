import joblib
import pandas as pd
import os
import json
import numpy as np
from loguru import logger


class RansomwareDetector:
    """Primary behavioral ransomware detector using the original 6-feature model."""

    def __init__(self, model_path=None):
        if model_path is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            self.model_path = os.path.join(base_dir, "models", "ransomware_model.pkl")
        else:
            self.model_path = model_path

        self.model = None
        self.load_model()

    def load_model(self):
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                logger.info(f"Model loaded successfully from {self.model_path}")
            except Exception as e:
                logger.error(f"Failed to load model from {self.model_path}: {e}")
                self.model = None
        else:
            logger.warning(f"Model not found at {self.model_path}. Please train it first.")

    def _unwrap_model(self):
        """Unwrap model from CalibratedClassifierCV or Pipeline to get the base estimator."""
        model = self.model
        if model is None:
            return None
        if hasattr(model, 'calibrated_classifiers_'):
            try:
                model = model.calibrated_classifiers_[0].estimator
            except Exception:
                pass
        if hasattr(model, 'named_steps'):
            for step_name in reversed(list(model.named_steps.keys())):
                step = model.named_steps[step_name]
                if hasattr(step, 'predict'):
                    model = step
                    break
        return model

    FEATURE_ORDER = [
        'file_entropy', 'file_mod_rate', 'crypto_api_usage',
        'shadow_copy_del', 'registry_persistence', 'process_anomaly_score'
    ]

    def predict(self, features: dict):
        """
        Predicts the probability of ransomware given a feature dictionary.
        Returns: (is_ransomware: bool, probability: float, risk_level: str)
        """
        if not self.model:
            return False, 0.0, "Unknown"

        input_df = pd.DataFrame([features], columns=self.FEATURE_ORDER)

        try:
            prob = self.model.predict_proba(input_df)[0][1]
        except Exception as e:
            logger.error(f"predict_proba failed: {e}")
            try:
                pred = self.model.predict(input_df)
                prob = float(pred[0])
            except Exception:
                return False, 0.0, "Unknown"

        is_ransomware = prob > 0.5

        risk_level = "Low"
        if prob > 0.3: risk_level = "Medium"
        if prob > 0.7: risk_level = "High"
        if prob > 0.9: risk_level = "Critical"

        return is_ransomware, prob, risk_level

    def get_feature_importance(self):
        """Extracts feature importance handling VotingClassifier, Pipeline, CalibratedClassifierCV, etc."""
        if not self.model:
            return {name: 0.0 for name in self.FEATURE_ORDER}

        model = self._unwrap_model()
        if model is None:
            return {name: 0.0 for name in self.FEATURE_ORDER}

        if hasattr(model, "feature_importances_"):
            fi = np.array(model.feature_importances_, dtype=float)
            if len(fi) == len(self.FEATURE_ORDER):
                if fi.sum() > 0:
                    fi = fi / fi.sum()
                return {name: float(val) for name, val in zip(self.FEATURE_ORDER, fi)}

        if hasattr(model, "estimators_") and hasattr(model, "named_estimators_"):
            parts = []
            for name, est in model.named_estimators_.items():
                if hasattr(est, "feature_importances_"):
                    arr = np.array(est.feature_importances_, dtype=float)  # type: ignore[union-attr]
                    if len(arr) == len(self.FEATURE_ORDER) and arr.sum() > 0:
                        parts.append(arr / arr.sum())
                elif name == "xgb" and hasattr(est, "get_booster"):
                    try:
                        booster = est.get_booster()  # type: ignore[union-attr]
                        scores = booster.get_score(importance_type="gain")
                        xgb_arr = np.zeros(len(self.FEATURE_ORDER), dtype=float)
                        for i in range(len(self.FEATURE_ORDER)):
                            key = f"f{i}"
                            if key in scores:
                                xgb_arr[i] = float(scores[key])
                        if xgb_arr.sum() > 0:
                            parts.append(xgb_arr / xgb_arr.sum())
                    except Exception:
                        pass
            if parts:
                avg = np.mean(parts, axis=0)
                if avg.sum() > 0:
                    avg = avg / avg.sum()
                return {name: float(val) for name, val in zip(self.FEATURE_ORDER, avg)}

        logger.warning("Could not extract feature importance - returning uniform weights")
        uniform = 1.0 / len(self.FEATURE_ORDER)
        return {name: uniform for name in self.FEATURE_ORDER}


# ── Production Multi-Model System ─────────────────────────────

class BehavioralDetector:
    """
    LightGBM behavioral detection model trained on CIC-MalMem-2022.
    Uses 57 memory-analysis features (pslist, dlllist, handles, malfind, etc.)
    """

    def __init__(self, model_dir=None):
        if model_dir is None:
            model_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "models"
            )
        self.model_path = os.path.join(model_dir, "behavioral_model.pkl")
        self.model = None
        self.scaler = None
        self.feature_names = None
        self.load()

    def load(self):
        if not os.path.exists(self.model_path):
            logger.warning(f"Behavioral model not found at {self.model_path}")
            return
        try:
            bundle = joblib.load(self.model_path)
            self.model = bundle["model"]
            self.scaler = bundle["scaler"]
            self.feature_names = bundle["feature_names"]
            logger.info(f"Behavioral model loaded ({len(self.feature_names)} features)")
        except Exception as e:
            logger.error(f"Failed to load behavioral model: {e}")

    @property
    def is_loaded(self):
        return self.model is not None

    def predict(self, features: dict) -> dict:
        """
        Predict malware probability from behavioral features.
        Returns dict with is_malware, probability, risk_level.
        """
        if self.model is None or self.scaler is None or self.feature_names is None:
            return {"is_malware": False, "probability": 0.0, "risk_level": "Unknown", "model": "behavioral"}

        # Build feature vector in correct order
        vec = np.array([[features.get(f, 0.0) for f in self.feature_names]])
        vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
        vec_scaled = self.scaler.transform(vec)

        prob = float(self.model.predict_proba(vec_scaled)[0][1])
        is_malware = prob > 0.5
        risk_level = "Low"
        if prob > 0.3: risk_level = "Medium"
        if prob > 0.7: risk_level = "High"
        if prob > 0.9: risk_level = "Critical"

        return {
            "is_malware": is_malware,
            "probability": round(float(prob), 4),
            "risk_level": risk_level,
            "model": "behavioral"
        }

    def get_feature_importance(self, top_n=10):
        if self.model is None or self.feature_names is None:
            return {}
        fi = self.model.feature_importances_
        top_idx = np.argsort(fi)[-top_n:][::-1]
        return {self.feature_names[i]: float(fi[i]) for i in top_idx}


class MalwareCategorizer:
    """
    BODMAS-based malware categorizer.
    Binary classifier + multi-class categorizer (trojan, ransomware, worm, etc.)
    """

    def __init__(self, model_dir=None):
        if model_dir is None:
            model_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "models"
            )
        self.model_path = os.path.join(model_dir, "bodmas_model.pkl")
        self.model = None
        self.categorizer = None
        self.label_encoder = None
        self.category_names = []
        self.top_feature_indices = None
        self.load()

    def load(self):
        if not os.path.exists(self.model_path):
            logger.warning(f"BODMAS model not found at {self.model_path}")
            return
        try:
            bundle = joblib.load(self.model_path)
            self.model = bundle["model"]
            self.categorizer = bundle.get("categorizer")
            self.label_encoder = bundle.get("label_encoder")
            self.category_names = bundle.get("category_names", [])
            self.top_feature_indices = bundle.get("top_feature_indices")
            logger.info(f"BODMAS model loaded (categories: {len(self.category_names)})")
        except Exception as e:
            logger.error(f"Failed to load BODMAS model: {e}")

    @property
    def is_loaded(self):
        return self.model is not None

    def get_categories(self):
        return self.category_names


class ProductionModelManager:
    """
    Unified manager for all production models.
    Provides a single interface for multi-model predictions and metrics.
    """

    def __init__(self, model_dir=None):
        if model_dir is None:
            model_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "models"
            )
        self.model_dir = model_dir
        self.metrics_path = os.path.join(model_dir, "training_metrics.json")

        # Load all models
        self.behavioral = BehavioralDetector(model_dir)
        self.categorizer = MalwareCategorizer(model_dir)

        # Load training metrics
        self.training_metrics = self._load_metrics()

    def _load_metrics(self):
        if os.path.exists(self.metrics_path):
            try:
                with open(self.metrics_path, "r") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Failed to load training metrics: {e}")
        return {}

    def get_model_status(self):
        """Returns status of all loaded models."""
        return {
            "behavioral": {
                "loaded": self.behavioral.is_loaded,
                "features": len(self.behavioral.feature_names) if self.behavioral.feature_names else 0,
                "metrics": self.training_metrics.get("behavioral", {}),
            },
            "bodmas": {
                "loaded": self.categorizer.is_loaded,
                "categories": self.categorizer.category_names,
                "metrics": self.training_metrics.get("bodmas", {}),
            },
            "ember": {
                "metrics": self.training_metrics.get("ember", {}),
            },
            "pipeline": self.training_metrics.get("pipeline", {}),
        }

    def get_all_metrics(self):
        """Returns all training metrics for the /model/performance endpoint."""
        return self.training_metrics

    def behavioral_predict(self, features: dict) -> dict:
        """Run behavioral model prediction."""
        return self.behavioral.predict(features)

    def get_behavioral_importance(self, top_n=10):
        """Get top behavioral feature importances."""
        return self.behavioral.get_feature_importance(top_n)
