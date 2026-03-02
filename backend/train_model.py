import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os

# Create synthetic dataset for Ransomware Detection
def generate_synthetic_data(n_samples=5000):
    np.random.seed(42)
    
    # Benign behavior (Label 0)
    n_benign = int(n_samples * 0.7)
    benign_data = {
        'file_entropy': np.random.normal(4.5, 1.0, n_benign), # Normal files
        'file_mod_rate': np.random.exponential(2, n_benign),  # Low modification rate
        'crypto_api_usage': np.random.poisson(1, n_benign),   # Rare crypto calls
        'shadow_copy_del': np.zeros(n_benign),                # No shadow copy deletion
        'registry_persistence': np.random.binomial(1, 0.05, n_benign), # Rare persistence
        'process_anomaly_score': np.random.beta(2, 8, n_benign), # Low anomaly
        'label': 0
    }
    
    # Ransomware behavior (Label 1)
    n_malware = n_samples - n_benign
    malware_data = {
        'file_entropy': np.random.normal(7.8, 0.5, n_malware), # High entropy (encrypted)
        'file_mod_rate': np.random.exponential(50, n_malware), # High modification rate
        'crypto_api_usage': np.random.poisson(20, n_malware),  # Frequent crypto calls
        'shadow_copy_del': np.random.binomial(1, 0.9, n_malware), # High chance of deletion
        'registry_persistence': np.random.binomial(1, 0.8, n_malware), # High persistence
        'process_anomaly_score': np.random.beta(8, 2, n_malware), # High anomaly
        'label': 1
    }
    
    df_benign = pd.DataFrame(benign_data)
    df_malware = pd.DataFrame(malware_data)
    
    df = pd.concat([df_benign, df_malware], ignore_index=True)
    
    # Clip values to realistic ranges
    df['file_entropy'] = df['file_entropy'].clip(0, 8.0)
    
    return df.sample(frac=1).reset_index(drop=True)

def train_and_save_model():
    print("Generating synthetic dataset...")
    df = generate_synthetic_data()
    
    X = df.drop('label', axis=1)
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print(f"Training on {len(X_train)} samples...")
    
    # Ensemble Model: Random Forest + XGBoost
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    xgb = XGBClassifier(use_label_encoder=False, eval_metric='logloss', random_state=42)
    
    ensemble = VotingClassifier(estimators=[
        ('rf', rf),
        ('xgb', xgb)
    ], voting='soft')
    
    ensemble.fit(X_train, y_train)
    
    # Evaluation
    y_pred = ensemble.predict(X_test)
    print("Model Accuracy:", accuracy_score(y_test, y_pred))
    print(classification_report(y_test, y_pred))
    
    # Save Model
    model_path = os.path.join("backend", "models", "ransomware_model.pkl")
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(ensemble, model_path)
    print(f"Model saved to {model_path}")

if __name__ == "__main__":
    train_and_save_model()
