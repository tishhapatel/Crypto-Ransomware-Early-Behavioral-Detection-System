# 🛡️ Sentinel: Production-Grade Ransomware & Malware Detection System

Welcome to the **Sentinel** project—an end-to-end, production-ready machine learning pipeline and SOC (Security Operations Center) dashboard designed to detect and mitigate zero-day ransomware and PE malware threats.

This project combines deep static analysis with real-time heuristic behavioral tracing, wrapped in a scalable, heavily-monitored web architecture.

## 🌟 Core Features

### 🧠 Dual-Engine Machine Learning
*   **Static PE Analysis (EMBER 2024):** A highly optimized, 1,500-tree `LightGBM` model trained on the massive EMBER 2024 feature dataset (708,000+ real-world malicious and benign samples). This model serves as the first line of defense, rapidly classifying binaries before they execute.
*   **Dynamic Behavioral Tracing:** A balanced `VotingClassifier` (Random Forest + XGBoost) trained on embedded fasttext execution traces. It abstracts complex system events down to 6 core semantic indicators:
    *   File Entropy changes
    *   File Modification Rate
    *   Cryptographic API Usage
    *   Shadow Copy Deletion (`vssadmin`)
    *   Registry Persistence attempts
    *   Process Anomaly Scores

### ⚙️ Robust Backend Architecture
*   **High-Performance API:** Built on asynchronous `FastAPI` and served via `uvicorn`.
*   **Production Telemetry:** Includes built-in `/system/info` (hardware utilization tracking) and `/model/performance` (ML metrics reporting) endpoints.
*   **Threat Protection:** Secured with `slowapi` rate limiting to prevent API abuse and automated scraping.
*   **Real-Time Subsystem:** Features robust WebSockets for streaming live alerts and process snapshots directly to the frontend.

### 💻 Advanced SOC Dashboard
*   **"Cyber" UI/UX:** A visually stunning React + Vite frontend utilizing TailwindCSS, Framer Motion, and Recharts.
*   **System Health Monitoring:** Live monitoring of OS environments, CPU/Memory load, and strictly tracked active ML models running in the backend.
*   **Mitigation Actions:** Integrated buttons to simulate "Kill Process" or "Quarantine" commands on detected malicious payloads.
*   **Automated Retraining:** UI workflows to upload new `.csv` datasets, balance features, and seamlessly retrain the underlying models on the fly.

## 🛠️ Tech Stack
*   **Machine Learning:** `scikit-learn`, `LightGBM`, `XGBoost`, `imbalanced-learn`, `pandas`, `numpy`
*   **Backend:** `Python 3`, `FastAPI`, `uvicorn`, `SQLAlchemy`, `slowapi`
*   **Frontend:** `React`, `Vite`, `TailwindCSS`, `Framer Motion`, `Lucide Icons`, `Recharts`

## 🚀 Quick Start (Development)
1. **Backend:**
   ```bash
   cd backend
   pip install -r requirements.txt
   python -m uvicorn app.main:app --host 0.0.0.0 --port 8888
   ```

2. **Frontend:**
   ```bash
   cd frontend_app
   npm install
   npm run dev
   ```

## 📊 Datasets
*   The models backing this project were trained using real datasets, ensuring accurate, production-grade heuristics mapping.
*   *Note: Source dataset binaries (EMBER, Fasttext CSVs) are ignored in version control (`.gitignore`) to comply with Git storage limits.*
