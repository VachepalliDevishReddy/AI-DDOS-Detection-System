# AI-Powered Multi-Layer Cybersecurity Threat Detection System

An AI-powered cybersecurity prototype designed to detect DDoS/attack-like network traffic, identify anomalous traffic patterns, analyze behavioral changes, predict near-future threats, and provide a foundation for a broader multi-layer cybersecurity threat detection and response framework.

The project is being developed incrementally. The current mini-project implementation contains **four integrated security modules** with a unified **Sentinel AI** security dashboard. Additional threat-scoring, explainability, and response modules are planned as part of the major-project extension.

---

## 📋 Table of Contents

- [Project Overview](#-project-overview)
- [Problem Statement](#-problem-statement)
- [Project Objectives](#-project-objectives)
- [Current Implementation](#-current-implementation)
- [Module 1 — DDoS Detection](#module-1--ddos-detection)
- [Module 2 — Device/Traffic Fingerprinting](#module-2--devicetraffic-fingerprinting)
- [Module 3 — Behavioral Analytics](#module-3--behavioral-analytics)
- [Module 4 — Predictive Threat Detection](#module-4--predictive-threat-detection)
- [Sentinel AI Dashboard](#-sentinel-ai-dashboard)
- [Current System Architecture](#-current-system-architecture)
- [Current Results](#-current-results)
- [Technology Stack](#-technology-stack)
- [Dataset](#-dataset)
- [Project Structure](#-project-structure)
- [API Documentation](#-api-documentation)
- [Running the Project](#-running-the-project)
- [Current Limitations](#-current-limitations)
- [Future Development](#-future-development)
- [Major Project Architecture](#-major-project-architecture)
- [Current vs Future System](#-current-vs-future-system)
- [Team](#-team)
- [Project Goal](#-project-goal)

---

# 🔍 Project Overview

Modern networks continuously generate large amounts of traffic, making it difficult to identify malicious activity using only traditional security mechanisms.

A cybersecurity system should not only determine whether traffic appears malicious, but should also analyze:

- Traffic characteristics
- Traffic anomalies
- Changes in traffic behavior
- Temporal patterns
- Potential future threats
- Evidence behind security decisions
- Appropriate defensive actions

This project proposes a **multi-layer AI-powered cybersecurity threat detection system** that progressively combines multiple security-analysis techniques.

The current prototype contains four integrated layers:

### Layer 1 — DDoS Detection

Uses a trained **Random Forest Classifier** to classify network-flow traffic as:

- `Benign`
- `Attack`

The current implementation uses five validated network-flow features rather than attempting to fabricate missing features.

### Layer 2 — Device/Traffic Fingerprinting

Analyzes selected network-flow characteristics against a benign traffic baseline to determine whether the observed traffic behavior is:

- `Normal`
- `Anomalous`

This module performs **traffic-behavior fingerprinting**. It does not claim to uniquely identify a physical device.

### Layer 3 — Behavioral Analytics

Analyzes a sequence of traffic-rate observations to identify behavioral changes such as:

- Increasing traffic trends
- Sudden bursts
- Persistent high traffic
- Escalation patterns

The resulting behavior classification is:

- `Normal`
- `Suspicious`
- `High Risk`

### Layer 4 — Predictive Threat Detection

Uses a **GRU-based temporal neural network** to analyze the recent sequence of network flows and estimate whether a threat is likely to occur within the next few flows.

The current predictive model:

- Uses the previous **10 traffic flows**
- Uses **18 compact traffic features**
- Predicts threat occurrence within the **next 3 flows**
- Produces a future-threat probability
- Uses a threshold of `0.5` for classification

---

# 🎯 Problem Statement

Distributed Denial-of-Service and other network attacks can generate traffic patterns that are difficult to distinguish from legitimate activity using a single detection mechanism.

A more effective security architecture should combine multiple forms of evidence.

The objective of this project is therefore to develop a modular cybersecurity system capable of progressively moving from:

```text
Traffic Classification
        ↓
Traffic Anomaly Analysis
        ↓
Behavioral Analysis
        ↓
Threat Prediction
        ↓
Unified Threat Assessment
        ↓
Explainable Security Decisions
        ↓
Controlled Automated Response
```

The current mini-project implements the first four stages.

---

# 🚀 Project Objectives

The project aims to:

1. Detect DDoS/attack-like traffic using machine learning.
2. Analyze traffic characteristics against a benign baseline.
3. Detect unusual changes in traffic behavior.
4. Analyze temporal traffic sequences.
5. Predict whether a near-future threat is likely.
6. Build a modular cybersecurity architecture.
7. Provide a unified security dashboard.
8. Produce evidence that can be used for future threat scoring.
9. Add explainable AI capabilities.
10. Develop controlled automated response mechanisms.
11. Eventually support real-time network traffic analysis.

---

# 🛡️ Current Implementation

The current mini-project contains **four implemented and integrated modules**.

| Module | Function | Status |
|---|---|---|
| Module 1 | DDoS Detection | ✅ Implemented |
| Module 2 | Device/Traffic Fingerprinting | ✅ Implemented |
| Module 3 | Behavioral Analytics | ✅ Implemented |
| Module 4 | Predictive Threat Detection | ✅ Implemented |
| Module 5 | Unified Threat Scoring | 🔜 Planned |
| Module 6 | Explainable AI | 🔜 Planned |
| Module 7 | Automated Response | 🔜 Planned |

---

# Module 1 — DDoS Detection

## Purpose

The first module uses machine learning to classify network-flow traffic as benign or attack-like.

The current model is a **Random Forest Classifier trained specifically on five network-flow features**.

## Features

The model currently uses:

1. `ACK Flag Count`
2. `Init_Win_bytes_forward`
3. `Inbound`
4. `Flow Packets/s`
5. `Destination Port`

The five-feature architecture was intentionally designed to match the features currently collected by the prototype interface.

The system does **not** fabricate the remaining features required by the original 81-feature model.

## Pipeline

```text
User / Traffic Features
        ↓
Input Validation
        ↓
5-Feature Random Forest
        ↓
Prediction
        ↓
Benign / Attack
        ↓
Confidence
```

## Model

Algorithm:

```text
Random Forest Classifier
```

Model file:

```text
miniproject/backend/ddos_rf_model_5feature.pkl
```

Training script:

```text
miniproject/backend/train_ddos_5feature_model.py
```

## Dataset Processing

The balanced prototype dataset contains:

```text
BENIGN : 392
Syn    : 392
Total  : 784
```

The `Flow Packets/s` feature contained invalid infinite values in some records.

After removing invalid rows:

```text
BENIGN : 381
Syn    : 350
Total  : 731
```

A stratified train/test split was used.

The current holdout evaluation achieved **100% accuracy on that particular split**. This result should not be interpreted as a guarantee of generalization to unseen real-world traffic.

## Validation

The API validates:

- Missing features
- Non-numeric values
- NaN values
- Infinite values

Invalid requests are rejected rather than silently converted into predictions.

---

# Module 2 — Device/Traffic Fingerprinting

## Purpose

This module identifies whether observed traffic behavior differs significantly from a benign traffic baseline.

It uses seven network-flow characteristics:

- `ACK Flag Count`
- `Flow Duration`
- `Total Length of Fwd Packets`
- `Fwd Packet Length Mean`
- `Flow Packets/s`
- `Destination Port`
- `Init_Win_bytes_forward`

## Baseline

The module uses benign traffic statistics including:

- Median
- First quartile
- Third quartile
- Interquartile range

Observed traffic is compared against this baseline.

## Output

The module produces:

```text
Anomaly Score: 0–100
Classification: Normal / Anomalous
Threshold: 38
```

The score increases as traffic deviates further from the benign baseline.

The `Flow Packets/s` feature also receives tail amplification to better represent extreme traffic-rate deviations.

## Important Scope

This module performs **traffic-behavior fingerprinting**.

It should not be interpreted as guaranteed physical-device identification.

---

# Module 3 — Behavioral Analytics

## Purpose

The third module analyzes a sequence of traffic observations rather than a single network flow.

This allows the system to identify behavioral changes over time.

Example:

```text
150
170
250
600
2000
8000
20000
```

This pattern represents rapid escalation and can produce a high behavioral-risk score.

## Behavioral Indicators

The module considers:

- Traffic trend
- Burst behavior
- Persistence
- Escalation
- Average traffic rate
- Maximum traffic rate

## Classification

| Score | Classification |
|---:|---|
| `< 50` | Normal |
| `50–74.99` | Suspicious |
| `≥ 75` | High Risk |

The current behavioral threshold is:

```text
BEHAVIOR_THRESHOLD = 50
```

High-risk threshold:

```text
HIGH_RISK_THRESHOLD = 75
```

---

# Module 4 — Predictive Threat Detection

## Purpose

The fourth module estimates whether recent traffic behavior is likely to become a threat in the near future.

Unlike Modules 1–3, which primarily evaluate the current observation or recent behavioral evidence, Module 4 explicitly models **temporal traffic sequences**.

## Model

The current implementation uses a:

```text
GRU — Gated Recurrent Unit
```

The model analyzes:

```text
Previous 10 flows
        ↓
GRU temporal model
        ↓
Future threat probability
        ↓
Threat likely / Threat unlikely
```

## Prediction Target

The model predicts whether **any threat occurs within the next 3 flows**.

The target is defined as:

```text
1 → At least one SYN/attack flow occurs in the next 3 flows
0 → All next 3 flows are BENIGN
```

This makes the module a short-horizon predictive component rather than another current-flow classifier.

## Features

The model uses 18 compact network-flow features:

```text
Flow Duration
Total Fwd Packets
Total Backward Packets
Total Length of Fwd Packets
Total Length of Bwd Packets
Flow Bytes/s
Flow Packets/s
Flow IAT Mean
Fwd Packets/s
Bwd Packets/s
ACK Flag Count
SYN Flag Count
RST Flag Count
Average Packet Size
Init_Win_bytes_forward
Init_Win_bytes_backward
Inbound
Destination Port
```

The target label is **not** used as an input feature.

## Model Artifacts

```text
miniproject/backend/predictive_module.py
miniproject/backend/predictive_threat_gru.pt
miniproject/backend/predictive_threat_scaler.pkl
miniproject/backend/predictive_threat_metrics.json
miniproject/backend/train_predictive_model.py
```

## Configuration

```text
Sequence Length      : 10 flows
Prediction Horizon   : 3 flows
Model                : GRU
Hidden Size          : 32
GRU Layers           : 1
Prediction Threshold : 0.5
```

A `StandardScaler` is fitted on the training data and reused during inference.

## Evaluation

The temporal experiment used a chronological train/validation/test split.

Test-set results:

```text
Accuracy  : 95.24%
Precision : 95.24%
Recall    : 100.00%
F1 Score  : 97.56%
ROC-AUC   : 0.814
```

Test confusion matrix:

```text
[[0, 5],
 [0, 100]]
```

The test target distribution was strongly imbalanced:

```text
Normal        : 5
Future Threat : 100
```

The GRU therefore predicted every test sample as future-threat in this particular test window.

A persistence baseline was also evaluated:

```text
Accuracy  : 86.09%
Precision : 98.94%
Recall    : 86.11%
F1 Score  : 92.08%
ROC-AUC    : 0.859
```

Therefore, the reported `95.24%` accuracy is **dataset- and split-specific** and should not be presented as proof of general predictive performance.

The ROC-AUC and class distribution are important when interpreting this experiment.

## Current Inference

The predictive API accepts a sequence of at least 10 flow observations and returns:

```text
Future Threat Likely
```

or:

```text
Future Threat Unlikely
```

along with:

- Future-threat probability
- Prediction threshold
- Prediction horizon
- Sequence length
- Model version
- Features used

---

# 🖥️ Sentinel AI Dashboard

The project includes a unified security dashboard called **Sentinel AI**.

The dashboard provides a SOC-style interface for interacting with the implemented modules.

Current dashboard/backend capabilities include:

- Security overview
- System/API status
- Seven-module security pipeline
- DDoS detection interface
- Traffic fingerprinting interface
- Behavioral analytics interface
- Predictive threat detection backend
- Detection results
- Evidence visualization
- Module readiness indicators

Current module status:

```text
Module 1 — DDoS Detection          READY
Module 2 — Traffic Fingerprinting  READY
Module 3 — Behavioral Analytics    READY
Module 4 — Predictive Detection    READY

Module 5 — Unified Threat Scoring  PLANNED
Module 6 — Explainable AI          PLANNED
Module 7 — Automated Response      PLANNED
```

---

# 🏗️ Current System Architecture

The current mini-project follows a Flask backend + React frontend architecture.

```text
                 Sentinel AI Dashboard
                         │
                         ▼
                  React / Vite UI
                         │
                         ▼
                    Flask API
                         │
       ┌─────────────────┼─────────────────┐
       │                 │                 │
       ▼                 ▼                 ▼
 DDoS Detection    Fingerprinting     Behavioral
    Module 1          Module 2          Module 3
       │                 │                 │
       ▼                 ▼                 ▼
  ML Prediction     Anomaly Score    Behavior Score
       │                 │                 │
       └─────────────────┼─────────────────┘
                         │
                         ▼
                 Predictive Module 4
                         │
                         ▼
                  Future Threat
                    Probability
                         │
                         ▼
                 Security Dashboard
```

The current prototype uses manually supplied feature values and traffic histories.

It does **not yet perform live packet capture or automatic network-flow extraction**.

---

# 📊 Current Results

The implemented modules have been tested individually and through the integrated Flask backend.

## Module 1

The five-feature Random Forest model successfully handles:

- Valid benign samples
- Attack-like samples
- Missing features
- Non-numeric values
- NaN values
- Infinite values

The current holdout evaluation achieved:

```text
Accuracy : 100%
```

on the evaluated split.

This result is dataset-specific and does not guarantee real-world performance.

## Module 2

Previously evaluated prototype performance:

```text
Accuracy  : 84.32%
Precision : 76.47%
Recall    : 99.15%
F1 Score  : 86.35%
```

Confusion matrix:

```text
TN = 82
FP = 36
FN = 1
TP = 117
```

These results describe the evaluated prototype dataset and should not be treated as universal real-world performance.

## Module 3

Normal traffic history:

```text
150, 160, 170, 180, 190
```

produced:

```text
Behavior Score: 26.52
Classification: Normal
```

An attack-like escalating history:

```text
150, 170, 250, 600, 2000, 8000, 20000
```

produced:

```text
Behavior Score: 100
Classification: High Risk
```

## Module 4

The GRU predictive model was successfully trained, saved, loaded by the Flask backend, and tested through the predictive API.

Example inference:

```text
Flows received            : 10
Prediction horizon        : 3 flows
Future-threat probability : 43.24%
Classification             : Future Threat Unlikely
Model                      : GRU
Model version              : GRU-v1
```

---

# 🧰 Technology Stack

## Frontend

- React
- Vite
- JavaScript
- CSS

## Backend

- Python
- Flask
- Flask-CORS
- Pandas
- NumPy
- Joblib

## Machine Learning

- scikit-learn
- Random Forest
- Statistical anomaly detection
- Behavioral trend analysis
- PyTorch
- GRU neural network
- StandardScaler

## Development

- Git
- GitHub
- Python virtual environment
- VS Code / compatible IDE

---

# 📁 Dataset

The project uses network-flow data derived from cybersecurity/DDoS traffic datasets.

The current working dataset contains:

```text
784 rows
88 columns

BENIGN : 392
Syn    : 392
```

The local dataset is:

```text
miniproject/dataset/balanced_syn.csv
```

Large/raw datasets are intentionally **excluded from Git tracking**.

The dataset is used locally for experimentation, model training, validation, and evaluation.

---

# 📂 Project Structure

```text
AI-DDOS-Detection-System/
│
├── .venv/
│
├── miniproject/
│   │
│   ├── backend/
│   │   ├── app.py
│   │   ├── ddos_rf_model.pkl
│   │   ├── ddos_rf_model_5feature.pkl
│   │   ├── train_ddos_5feature_model.py
│   │   ├── fingerprint_module.py
│   │   ├── behavioral_module.py
│   │   │
│   │   ├── predictive_module.py
│   │   ├── predictive_threat_gru.pt
│   │   ├── predictive_threat_metrics.json
│   │   ├── predictive_threat_scaler.pkl
│   │   └── train_predictive_model.py
│   │
│   ├── dataset/
│   │   └── balanced_syn.csv
│   │
│   ├── frontend/
│   │   ├── src/
│   │   │   ├── App.jsx
│   │   │   └── App.css
│   │   └── package.json
│   │
│   ├── notebooks/
│   │   ├── 02_Device_Fingerprinting.ipynb
│   │   └── 03_Model_Training.ipynb
│   │
│   ├── screenshots/
│   │
│   └── MODULE_1.md
│
├── requirements.txt
├── .gitignore
└── README.md
```

---

# 🔌 API Documentation

The Flask backend currently exposes endpoints for Modules 1–4.

## Health Check

```http
GET /health
```

Returns the backend and active module status.

## DDoS Prediction

```http
POST /predict
```

Accepts the five active DDoS model features and returns the predicted class and confidence.

## Active DDoS Model Features

```http
GET /predict/features
```

Returns the features expected by the current DDoS detection model.

## DDoS Sample Prediction

```http
POST /predict/sample
```

Runs prediction on a supplied sample.

## Multiple DDoS Samples

```http
POST /predict/samples
```

Runs prediction on multiple samples.

## Traffic Fingerprinting

```http
POST /fingerprint
```

Analyzes traffic against the benign fingerprint baseline.

## Fingerprinting Health

```http
GET /fingerprint/health
```

Returns the readiness/status of the fingerprinting module.

## Behavioral Analytics

```http
POST /behavior
```

Accepts a traffic-rate history and returns behavioral analysis.

## Behavioral Health

```http
GET /behavior/health
```

Returns the readiness/status of the behavioral analytics module.

## Predictive Threat Detection

```http
POST /predictive
```

Accepts a sequence of at least 10 traffic-flow observations and returns the predicted future-threat probability.

## Predictive Health

```http
GET /predictive/health
```

Returns the status of the GRU model and scaler.

## Metrics

```http
GET /metrics
```

Returns backend/module metrics exposed by the current API.

---

# ▶️ Running the Project

## 1. Activate the Python environment

From the project root:

```powershell
.\.venv\Scripts\Activate.ps1
```

## 2. Start the backend

From the project root:

```powershell
cd miniproject\backend
..\..\.venv\Scripts\python.exe app.py
```

The Flask API runs on:

```text
http://localhost:5000
```

Using the project virtual-environment interpreter is recommended because the predictive module requires PyTorch.

## 3. Start the frontend

Open another terminal:

```powershell
cd miniproject\frontend
npm run dev
```

The React/Vite development server normally runs on:

```text
http://localhost:5173
```

Open the displayed Vite URL in a browser.

---

# ⚠️ Current Limitations

The current implementation is a **mini-project prototype**, not a production network-defense system.

Current limitations include:

- Network traffic is not captured directly from a live interface.
- Flow features are currently supplied through the prototype interface/API.
- Automatic packet-to-flow feature extraction is not implemented yet.
- The DDoS classifier currently focuses on the evaluated BENIGN/SYN traffic classes.
- Module 4 predictive performance is based on a limited temporal experiment.
- The Module 4 test window has strong class imbalance.
- The predictive model should not be interpreted as a guarantee of future attack detection in real-world traffic.
- Unified threat scoring is not implemented yet.
- Explainable AI integration is not implemented yet.
- Automated response/enforcement is not implemented yet.
- Dataset-based evaluation does not guarantee real-world performance.
- Module 2 provides traffic-behavior fingerprinting rather than guaranteed physical-device identification.
- Live monitoring is not currently implemented.

---

# 🔮 Future Development

The next stages extend the four-module prototype into a complete seven-module cybersecurity framework.

## Module 5 — Unified Threat Scoring

The system will combine evidence from:

```text
DDoS Detection
      +
Fingerprinting
      +
Behavioral Analytics
      +
Predictive Probability
      ↓
Unified Threat Score
```

The output will include:

- Threat score
- Threat level
- Module contributions
- Evidence agreement
- Confidence
- Investigation priority

---

## Module 6 — Explainable AI

The system will explain why a traffic observation received a particular security assessment.

Planned capabilities include:

- Feature contribution analysis
- SHAP/LIME where appropriate for ML models
- Rule-based explanations for heuristic modules
- Top contributing indicators
- Human-readable security reasoning

ML explanations and heuristic reasoning will be kept conceptually separate.

---

## Module 7 — Automated Response

The final module will initially act as a controlled response-decision engine.

Possible decisions:

```text
MONITOR
ALERT
RATE_LIMIT
ISOLATE
BLOCK
```

The response engine will include safeguards such as:

- Dry-run mode
- Confidence requirements
- Module-agreement checks
- Cooldown periods
- Audit logging
- Safety controls

Actual network enforcement is planned for the major-project/live stage rather than the current prototype.

---

# 🌐 Major Project Architecture

The major-project extension will introduce live network traffic processing.

The planned architecture is:

```text
Live Network Interface
         ↓
Packet Capture
         ↓
Automatic Flow Generation
         ↓
Automatic Feature Extraction
         ↓
┌─────────────────────────────────────┐
│        Security Analysis Layer      │
│                                     │
│ Module 1 — DDoS Detection           │
│ Module 2 — Traffic Fingerprinting   │
│ Module 3 — Behavioral Analytics     │
│ Module 4 — Predictive Detection     │
│ Module 5 — Unified Threat Scoring   │
│ Module 6 — Explainable AI           │
│ Module 7 — Automated Response       │
└─────────────────────────────────────┘
         ↓
Unified Threat Assessment
         ↓
Real-Time Sentinel AI Dashboard
         ↓
Controlled / Automated Response
```

This architecture separates the current dataset-driven prototype from the future live-network implementation.

---

# 🔄 Current vs Future System

| Capability | Current Mini-Project | Major Project |
|---|---|---|
| DDoS Detection | ✅ | ✅ |
| Traffic Fingerprinting | ✅ | ✅ |
| Behavioral Analytics | ✅ | ✅ |
| Predictive Detection | ✅ | ✅ |
| Unified Threat Score | Planned | ✅ |
| Explainable AI | Planned | ✅ |
| Automated Response | Planned | ✅ |
| Manual Feature Input | ✅ | Optional |
| Live Packet Capture | ❌ | Planned |
| Automatic Flow Generation | ❌ | Planned |
| Automatic Feature Extraction | ❌ | Planned |
| Real-Time Detection | ❌ | Planned |
| Real Network Enforcement | ❌ | Planned |

---

# 👥 Team

### Vachepalli Devish Reddy

24MPCS / CSE

### Chagarla Usha Sri

24MPCS / CSE

### Pothuganti Venkata Sai Athresh

24MPCS / CSE

---

# 🎯 Project Goal

The long-term goal is to develop a modular cybersecurity platform that moves beyond simple attack classification.

Instead of asking only:

> **"Is this traffic malicious?"**

the system aims to answer:

> **"What is happening, how abnormal is it, how is the behavior changing, is it likely to become a threat, why does the system believe that, and what should be done?"**

The current four-module Sentinel AI prototype establishes the foundation for that seven-layer cybersecurity architecture.