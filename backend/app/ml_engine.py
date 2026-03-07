import joblib
import pandas as pd
import os
import numpy as np
from loguru import logger

class RansomwareDetector:
    def __init__(self, model_path=None):
        if model_path is None:
            # Look for model relative to this file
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
        # Unwrap CalibratedClassifierCV
        if hasattr(model, 'calibrated_classifiers_'):
            try:
                model = model.calibrated_classifiers_[0].estimator
            except Exception:
                pass
        # Unwrap Pipeline / ImbPipeline
        if hasattr(model, 'named_steps'):
            for step_name in reversed(list(model.named_steps.keys())):
                step = model.named_steps[step_name]
                if hasattr(step, 'predict'):
                    model = step
                    break
        return model

    def predict(self, features: dict):
        """
        Predicts the probability of ransomware given a feature dictionary.
        Returns: (is_ransomware: bool, probability: float, risk_level: str)
        """
        if not self.model:
            return False, 0.0, "Unknown"

        # Ensure correct feature order matching training
        feature_order = [
            'file_entropy', 'file_mod_rate', 'crypto_api_usage', 
            'shadow_copy_del', 'registry_persistence', 'process_anomaly_score'
        ]
        
        # Create DataFrame for single prediction
        input_df = pd.DataFrame([features], columns=feature_order)
        
        # Get probability of class 1 (Ransomware)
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
        """
        Extracts feature importance from the model, handling:
        - VotingClassifier (RF + XGBoost)
        - Single RandomForest / XGBoost
        - CalibratedClassifierCV wrappers
        - Pipeline objects
        - LightGBM models
        """
        feature_order = [
            'file_entropy', 'file_mod_rate', 'crypto_api_usage',
            'shadow_copy_del', 'registry_persistence', 'process_anomaly_score'
        ]
        if not self.model:
            return {name: 0.0 for name in feature_order}

        model = self._unwrap_model()
        if model is None:
            return {name: 0.0 for name in feature_order}

        # Direct feature_importances_ (RF, LightGBM, single XGBoost)
        if hasattr(model, "feature_importances_"):
            fi = np.array(model.feature_importances_, dtype=float)
            if len(fi) == len(feature_order):
                if fi.sum() > 0:
                    fi = fi / fi.sum()
                return {name: float(val) for name, val in zip(feature_order, fi)}

        # VotingClassifier — average across estimators
        if hasattr(model, "estimators_") and hasattr(model, "named_estimators_"):
            parts = []
            for name, est in model.named_estimators_.items():
                if hasattr(est, "feature_importances_"):
                    arr = np.array(est.feature_importances_, dtype=float)
                    if len(arr) == len(feature_order) and arr.sum() > 0:
                        parts.append(arr / arr.sum())
                elif name == "xgb" and hasattr(est, "get_booster"):
                    try:
                        booster = est.get_booster()
                        scores = booster.get_score(importance_type="gain")
                        xgb_arr = np.zeros(len(feature_order), dtype=float)
                        for i in range(len(feature_order)):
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
                return {name: float(val) for name, val in zip(feature_order, avg)}

        # Fallback: return uniform
        logger.warning("Could not extract feature importance — returning uniform weights")
        uniform = 1.0 / len(feature_order)
        return {name: uniform for name in feature_order}
