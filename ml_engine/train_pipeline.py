import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest, VotingClassifier
from sklearn.neural_network import MLPClassifier
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, roc_curve
import logging

logger = logging.getLogger(__name__)

from typing import Optional, Any

class MLPipeline:
    def __init__(self, data_path: str, model_save_path: str):
        self.data_path = data_path
        self.model_save_path = model_save_path
        self.model: Optional[Any] = None
        self.iso_forest: Optional[Any] = None

    def load_data(self):
        # Placeholder for loading datasets (EMBER, CIC-MalMem, etc.)
        if not os.path.exists(self.data_path):
            raise FileNotFoundError(f"Dataset not found at {self.data_path}")
        return pd.read_csv(self.data_path)

    def train_models(self, X_train, y_train):
        logger.info("Training multiple models...")
        rf = RandomForestClassifier(n_estimators=100, random_state=42)
        xgb_model = xgb.XGBClassifier(use_label_encoder=False, eval_metric='logloss', random_state=42)
        nn = MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=500, random_state=42)
        
        # Build ensemble model
        self.model = VotingClassifier(
            estimators=[
                ('rf', rf),
                ('xgb', xgb_model),
                ('nn', nn)
            ],
            voting='soft'
        )
        assert self.model is not None
        self.model.fit(X_train, y_train)

        # Isolation Forest for anomaly detection
        self.iso_forest = IsolationForest(contamination=0.05, random_state=42)
        assert self.iso_forest is not None
        self.iso_forest.fit(X_train)

    def evaluate(self, X_test, y_test):
        logger.info("Evaluating ensemble model...")
        assert self.model is not None
        preds = self.model.predict(X_test)
        probs = self.model.predict_proba(X_test)[:, 1]

        metrics = {
            "precision": precision_score(y_test, preds),
            "recall": recall_score(y_test, preds),
            "f1_score": f1_score(y_test, preds),
            "roc_auc": roc_auc_score(y_test, probs)
        }
        return metrics

    def save_model(self):
        os.makedirs(os.path.dirname(self.model_save_path), exist_ok=True)
        joblib.dump(self.model, self.model_save_path)
        logger.info(f"Model saved to {self.model_save_path}")

    def run_pipeline(self):
        df = self.load_data()
        X = df.drop(columns=["label"])
        y = df["label"]
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        
        self.train_models(X_train, y_train)
        metrics = self.evaluate(X_test, y_test)
        logger.info(f"Evaluation metrics: {metrics}")
        self.save_model()

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # pipeline = MLPipeline(data_path="path/to/dataset.csv", model_save_path="models/ensemble_model.pkl")
    # pipeline.run_pipeline()
