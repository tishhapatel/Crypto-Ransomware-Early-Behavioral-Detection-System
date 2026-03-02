# System Architecture

## High-Level Diagram

```mermaid
graph TD
    subgraph "Windows Endpoint"
        A[Sysmon/ETW Logs] -->|Log Forwarder| B(Data Ingestion API)
        C[File System Driver] -->|File Events| B
    end

    subgraph "Backend (FastAPI)"
        B --> D{Feature Extraction}
        D -->|Features| E[ML Inference Engine]
        E -->|Risk Score| F[WebSocket Manager]
        
        subgraph "ML Core"
            M1[Random Forest]
            M2[XGBoost]
            E --> M1 & M2
        end
    end

    subgraph "Frontend (React)"
        F -->|JSON Stream| G[Dashboard UI]
        G --> H[Risk Gauge]
        G --> I[Entropy Graph]
        G --> J[Process Tree]
    end
```

## Components

### 1. Data Ingestion Layer
- **Input**: Simulated Sysmon logs, File System events.
- **Features**: 
  - `file_entropy`: Shannon entropy of modified files.
  - `file_mod_rate`: Rate of file modifications per second.
  - `shadow_copy_del`: Detection of `vssadmin delete shadows`.
  - `crypto_api_usage`: Frequency of CryptEncrypt/CryptDecrypt calls.

### 2. ML Engine
- **Ensemble Model**: Combines Random Forest (for robustness) and XGBoost (for performance).
- **Training**: Trained on synthetic dataset representing benign vs. ransomware behavioral patterns.
- **Output**: Probability score (0-1.0).

### 3. Frontend Dashboard
- **Tech Stack**: React, Vite, TailwindCSS, Framer Motion, Recharts.
- **Design**: "Cyber" dark mode with glassmorphism.
- **Real-time**: WebSocket connection for sub-second updates.
