# RansomwareGuard: Viva & Presentation Guide

This document is specifically structured to help you answer questions during your academic Viva or project presentation. It details exactly how your project operates under the hood based on your actual codebase logic.

---

## 1. How does the project differentiate between a legitimate file/process and a suspicious one?
Your system shifts the paradigm from analyzing *what a file is* (its signature) to *what a file does* (its behavior). 
It differentiates processes by observing **Semantic Execution Traces**:
- **Entropy Spikes:** Normal programs (like a text editor saving a file) have stable entropy (randomness). Encrypted files approach the maximum mathematical entropy constraint (close to 8.0). If a process starts rapidly overwriting files with high-entropy bytes, it is flagged.
- **System Destructiveness:** Legitimate software rarely deletes system backup volume shadows (`vssadmin delete shadows`). Your behavioral engine actively monitors for this (`shadow_copy_del` feature).
- **Extension Shifting:** Ransomware renames files to new, random extensions (e.g., `.document` to `.encrypted`). The `rapid_extension_switch` behavior is heavily penalized in the rules engine.

---

## 2. What models are used & how do they detect malware?
Your project employs a highly robust **Machine Learning Ensemble** backed by a custom **5-Layer Detection Orchestrator**.

**The Core Machine Learning Models:**
1. **Random Forest Classifier:** Builds multiple decision trees to generalize behavioral boundary rules without overfitting.
2. **XGBoost Classifier:** A gradient boosting model optimized to detect subtle boundary anomalies (e.g., a process trying to masquerade as normal by slowing down its encryption).
3. **Voting Classifier & Calibration:** The Random Forest and XGBoost outputs are fused (Voting Classifier) and passed through a `CalibratedClassifierCV` (Sigmoid method) to provide mathematically sound probability scores rather than extreme binary predictions.

**How they detect:**
The models don't analyze the binary's code structure; they look at **Runtime Telemetry**. We extract 6 core metrics from the running process: `file_entropy`, `file_mod_rate`, `crypto_api_usage`, `shadow_copy_del`, `registry_persistence`, and `process_anomaly_score`. The ML models map these 6 coordinates into an algorithmic space to define if the process aligns closer to benign behavior or a simulated ransomware attack.

---

## 3. What types of malware is the project able to detect?
The primary engineered focus of the project is to detect **Zero-Day Ransomware** and **Crypto-Wipers**.
Due to the modular engine and the inclusion of the BODMAS Categorizer (`MalwareCategorizer` class) trained on massive memory malware datasets, the pipeline can theoretically categorize other malware families such as Trojans, Worms, and generic Droppers by observing anomalous process injection and registry hooks. However, its behavioral heuristics are perfectly tuned to catch ransomware.

---

## 4. Addressing the "Gaming Application" Edge Case (False Positive Prevention)
**The Viva Question:** *"If someone is playing a heavy game that opens, modifies, and streams multiple files simultaneously across the system, how do you prevent false positives?"*

**Your Answer:** "A game will definitely trigger extremely high file modification rates (`file_mod_rate`). In traditional rule-based AVs, this alone might look suspicious. However, our 5-Layer ML Detection Engine evaluates the **combination** of features mathematically:
1. **No Cryptographic Abuse:** A game does not rapidly invoke cryptographic keygen APIs to systematically encrypt local user data (`crypto_api_usage` remains low).
2. **No Data Obfuscation:** Game data modifications preserve structural integrity; they do not result in a maximal entropy spike (the `file_entropy` feature stays within normal bounds, whereas ransomware spikes to ~7.99).
3. **No Ransom Behaviors:** A high-performance game will absolutely never attempt to execute shell commands to delete Windows Shadow Copies (`shadow_copy_del=0`) nor will it violently switch the extensions of every file in the `Documents` folder. 

Because the ML model takes all 6 structural inputs into account, it successfully identifies the high file IO as a benign workload because it lacks the surrounding destructive traits of ransomware."

---

## 5. What is the Confidence of the Project?
The confidence is calculated dynamically by your `LayeredDetectionEngine` and ML calibrations.
1. The ML models utilize `CalibratedClassifierCV` to translate abstract abstract tree distances into a **true Probability Percentage (0% to 100%)**. 
2. The orchestrator fuses 5 separate checks (Deterministic, Behavioral, Statistical, Temporal, ML Ensemble). By applying a weighted mathematical fusion (`score * effective_weight`), the system assigns the alert a severity (Low, Medium, High, Critical).
3. Because the training suite employed `SMOTE` (Synthetic Minority Over-sampling Technique) to handle class imbalances, the system is immensely resilient to false alarms, yielding excellent confidence metrics (as seen in the F1 scores printed during model training).

---

## 6. Project Workflow
Here is how an event linearly streams through the system:
1. **Telemetry Ingestion:** Endpoint processes are continuously monitored. Traces containing actions (Process IDs, Registry calls, file edits) are pushed to the backend API.
2. **Feature Engineering:** The API dynamically formats raw strings into the 6 numerical metrics expected by our models.
3. **5-Layer Evaluation (`detection_engine.py`):** The data passes the gauntlet:
   - *Layer 1:* YARA / IOC Engine (Checks deterministic bad hashes).
   - *Layer 2:* Behavioral Rules Engine (Checks if strict heuristics are breached).
   - *Layer 3 & 5:* Statistical and Temporal pattern checks.
   - *Layer 4:* The ML Ensemble (Random Forest + XGBoost) evaluates the numeric probability mathematically.
4. **Scoring & Alerting:** A fused consensus score is created. If the final confidence breaches the **65.0 threshold**, the process is officially flagged as Ransomware, and the system issues an escalation policy signal to stop the activity.

---

## 7. Comparison with Available Market Tools
**Traditional Antivirus Security (AV):** 
- Relies almost entirely on **Signatures** (Hash checking). If a malware author simply changes 1 byte of code, the Hash changes entirely, and the traditional AV ignores the threat (Zero-Day vulnerabilities).

**Your Project (Next-Gen AI Platform):** 
- Employs **Behavioral Sandbox Analysis** alongside **Machine Learning**. Even if the ransomware code is 100% unique and obfuscated, its *ultimate objective* (encrypt files, delete backups, persist on reboot) remains the exact same. Your models detect the malicious objective as it's executing on the system, catching obfuscated malware that bypasses all signature databases.

---

## 8. What Files & System Does it Focus On? How does it Differentiate Actively?
- **Target OS:** Designed strictly for Windows environments.
- **Focus Areas:** Active Process Memory (Process Anomalies), Windows Registry Hives (Autostart Keys), Windows File System I/O Streams (Entropy boundary calculations, modification rates), and the OS Volume Shadow Copy services.
- **Active Differentiation:** Instead of performing a "deep scan" on sleeping files residing idly on a hard drive (like Norton or McAfee), the platform is an **Active Detection System**. It hooks into process telemetry and scores physical actions happening in RAM and on Disk millisecond by millisecond. It stops the attack chain as the program acts out, actively differentiating based on the "intent" represented by those actions.
