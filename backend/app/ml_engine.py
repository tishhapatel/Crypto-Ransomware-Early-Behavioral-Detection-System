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
            self.model = joblib.load(self.model_path)
            logger.info("Model loaded successfully")
        else:
            logger.warning(f"Model not found at {self.model_path}. Please train it first.")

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
        prob = self.model.predict_proba(input_df)[0][1]
        is_ransomware = prob > 0.5
        
        risk_level = "Low"
        if prob > 0.3: risk_level = "Medium"
        if prob > 0.7: risk_level = "High"
        if prob > 0.9: risk_level = "Critical"
        
        return is_ransomware, prob, risk_level

    def get_feature_importance(self):
        feature_order = [
            'file_entropy', 'file_mod_rate', 'crypto_api_usage',
            'shadow_copy_del', 'registry_persistence', 'process_anomaly_score'
        ]
        if not self.model:
            return {name: 0.0 for name in feature_order}
        if hasattr(self.model, "feature_importances_"):
            fi = np.array(self.model.feature_importances_, dtype=float)
            if fi.sum() > 0:
                fi = fi / fi.sum()
            return {name: float(val) for name, val in zip(feature_order, fi)}
        if hasattr(self.model, "estimators_") and self.model.estimators_:
            rf_imp = None
            xgb_imp = None
            for name, est in getattr(self.model, "estimators_", []):
                if name == "rf" and hasattr(est, "feature_importances_"):
                    arr = np.array(est.feature_importances_, dtype=float)
                    rf_imp = arr / arr.sum() if arr.sum() > 0 else arr
                if name == "xgb":
                    try:
                        booster = est.get_booster()
                        scores = booster.get_score(importance_type="gain")
                        xgb_arr = np.zeros(len(feature_order), dtype=float)
                        for i, _ in enumerate(feature_order):
                            key = f"f{i}"
                            if key in scores:
                                xgb_arr[i] = float(scores[key])
                        xgb_imp = xgb_arr / xgb_arr.sum() if xgb_arr.sum() > 0 else xgb_arr
                    except Exception:
                        pass
            if rf_imp is not None or xgb_imp is not None:
                parts = [arr for arr in [rf_imp, xgb_imp] if arr is not None]
                avg = np.mean(parts, axis=0)
                if avg.sum() > 0:
                    avg = avg / avg.sum()
                return {name: float(val) for name, val in zip(feature_order, avg)}
        return {name: 0.0 for name in feature_order}

    def get_feature_importance(self):
        """
        Extracts feature importance from the underlying Random Forest model
        (XGBoost importance is harder to extract from VotingClassifier directly in a generic way,
        so we approximate with RF or just return static for demo if needed).
        For VotingClassifier, we can access the estimators.
        """
        if not self.model:
            return {}
            
        try:
            # Access Random Forest estimator
            rf_model = self.model.named_estimators_['rf']
            importances = rf_model.feature_importances_
            feature_names = [
                'file_entropy', 'file_mod_rate', 'crypto_api_usage', 
                'shadow_copy_del', 'registry_persistence', 'process_anomaly_score'
            ]
            return dict(zip(feature_names, importances))
        except Exception as e:
            logger.error(f"Error getting feature importance: {e}")
            return {}
