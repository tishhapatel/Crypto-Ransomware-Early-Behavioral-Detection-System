import logging
import numpy as np
import lightgbm as lgb
import joblib
import thrember

from sklearn.metrics import accuracy_score, roc_auc_score, classification_report

DATASET_PATH = r"C:/Users/SAHIL/Downloads/datset1"
MODEL_OUTPUT = r"C:/Users/SAHIL/Downloads/datset1/lgbm_malware_model.pkl"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def load_dataset():
    logging.info("Loading EMBER dataset...")
    X_train, y_train = thrember.read_vectorized_features(
        DATASET_PATH,
        subset="train"
    )
    X_test, y_test = thrember.read_vectorized_features(
        DATASET_PATH,
        subset="test"
    )
    logging.info("Dataset loaded")
    print("Training samples:", X_train.shape)
    print("Testing samples:", X_test.shape)
    return X_train, y_train, X_test, y_test

def train_model(X_train, y_train):
    logging.info("Training LightGBM malware classifier...")
    model = lgb.LGBMClassifier(
        n_estimators=1200,
        learning_rate=0.05,
        num_leaves=128,
        max_depth=-1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="binary",
        n_jobs=-1
    )
    model.fit(X_train, y_train)
    logging.info("Training complete")
    return model

def evaluate_model(model, X_test, y_test):
    logging.info("Evaluating model...")
    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 1]
    accuracy = accuracy_score(y_test, predictions)
    auc = roc_auc_score(y_test, probabilities)
    print("\n===== MODEL PERFORMANCE =====")
    print("Accuracy:", accuracy)
    print("ROC-AUC:", auc)
    print("\nClassification Report")
    print(classification_report(y_test, predictions))

def save_model(model):
    joblib.dump(model, MODEL_OUTPUT)
    logging.info("Model saved to:")
    logging.info(MODEL_OUTPUT)

def main():
    X_train, y_train, X_test, y_test = load_dataset()
    model = train_model(X_train, y_train)
    evaluate_model(model, X_test, y_test)
    save_model(model)

if __name__ == "__main__":
    main()

