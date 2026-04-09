## AI Ransomware Platform — local runbook (Windows)

This repo contains multiple components (agent, backend, dashboard, ML engine). The steps below focus on getting **training + FastAPI inference** running end-to-end.

### Project structure (high level)

- **`backend/`**: FastAPI API (`/predict`, auth, alerts, etc.). Loads the behavioral model from `backend/models/ransomware_model.pkl`.
- **`ml_engine/`**: Offline training utilities. Includes a working trainer for the bundled 2016 ransomware dataset.
- **`dataset/`**: Bundled datasets. Includes `dataset/ransomwaredataset2016-main/RansomwareData.csv` (Sgandurra et al., 2016).
- **`simulate_attack.py`**: Sends example telemetry payloads to the backend’s `/predict` endpoint.

### Dependencies

From repo root:

```bash
python -m pip install -r ai-ransomware-platform/requirements.txt
python -m pip install opentelemetry-api opentelemetry-sdk
```

### Train a model on the bundled 2016 dataset

This trains on `dataset/ransomwaredataset2016-main/RansomwareData.csv`.

- **Important**: the CSV is **headerless**; label is column `1` (0=goodware, 1=ransomware) and features start at column `3`.

Run:

```bash
cd ai-ransomware-platform
python -m ml_engine.train_pipeline
```

Artifacts:

- **Saved model bundle**: `ai-ransomware-platform/ml_engine/models/ransomwaredataset2016_xgb.joblib`

### Train the FastAPI `/predict` behavioral model (6 features)

The FastAPI endpoint expects a 6-feature vector:

- `file_entropy`, `file_mod_rate`, `crypto_api_usage`, `shadow_copy_del`, `registry_persistence`, `process_anomaly_score`

This repository does **not** include the original training CSVs referenced by `backend/train_model.py` (`fasttext-trainmodel.csv`, `fasttext-testmodel.csv`), so a reproducible synthetic trainer is provided to generate a working demo model aligned to the API schema.

Run:

```bash
cd ai-ransomware-platform/backend
python scripts/train_demo_behavioral_model.py --n 6000
```

Artifacts:

- **Saved model**: `ai-ransomware-platform/backend/models/ransomware_model.pkl`

### Start the backend and run inference

Start the API:

```bash
cd ai-ransomware-platform/backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

In a second terminal, run the simulator:

```bash
cd ai-ransomware-platform
python simulate_attack.py
```

### Common issues

- **`ModuleNotFoundError: opentelemetry`**:
  - Install `opentelemetry-api` + `opentelemetry-sdk` (see Dependencies above).
- **Pandas reads the 2016 CSV “wrong”**:
  - Use `pd.read_csv(..., header=None)`; otherwise the first sample is treated as the header.

