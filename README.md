# AI-Powered Multi-Layer Cybersecurity Threat Detection System

An AI-powered cybersecurity prototype designed to detect DDoS/attack-like network traffic, identify anomalous traffic patterns, analyze behavioral changes, and provide a foundation for a broader multi-layer cybersecurity threat detection and response framework.

The project is being developed in stages. The **current mini-project implementation contains three integrated security modules** with a unified **Sentinel AI** security dashboard. Additional predictive, scoring, explainability, and response modules are planned as part of the major-project extension.

---

## 📋 Table of Contents

- [Project Overview](#-project-overview)
- [Problem Statement](#-problem-statement)
- [Project Objectives](#-project-objectives)
- [Current Implementation](#-current-implementation)
- [Module 1 — DDoS Detection](#module-1--ddos-detection)
- [Module 2 — DeviceTraffic Fingerprinting](#module-2--devicetraffic-fingerprinting)
- [Module 3 — Behavioral Analytics](#module-3--behavioral-analytics)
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
- Anomalous traffic behavior
- Changes in traffic patterns
- Potential future threats
- Evidence behind security decisions
- Appropriate defensive actions

This project proposes a **multi-layer AI-powered cybersecurity threat detection system** that progressively combines multiple security-analysis techniques.

The current prototype contains three integrated layers:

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

The current mini-project implements the first three stages.

---

# 🚀 Project Objectives

The project aims to:

1. Detect DDoS/attack-like traffic using machine learning.
2. Analyze traffic characteristics against a benign baseline.
3. Detect unusual changes in traffic behavior.
4. Build a modular cybersecurity architecture.
5. Provide a unified security dashboard.
6. Produce evidence that can be used for future threat scoring.
7. Extend the system toward predictive threat detection.
8. Add explainable AI capabilities.
9. Develop controlled automated response mechanisms.
10. Eventually support real-time network traffic analysis.

---

# 🛡️ Current Implementation

The current mini-project contains **three implemented and integrated modules**.

| Module | Function | Status |
|---|---|---|
| Module 1 | DDoS Detection | ✅ Implemented |
| Module 2 | Device/Traffic Fingerprinting | ✅ Implemented |
| Module 3 | Behavioral Analytics | ✅ Implemented |
| Module 4 | Predictive Threat Detection | 🔜 Planned |
| Module 5 | Unified Threat Scoring | 🔜 Planned |
| Module 6 | Explainable AI | 🔜 Planned |
| Module 7 | Automated Response | 🔜 Planned |

---

# Module 1 — DDoS Detection

## Purpose

The first module uses machine learning to classify network-flow traffic as benign or attack-like.

The current model is a **Random Forest Classifier trained specifically on five network-flow features**.

### Features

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

The `Flow Packets/s` feature contained infinite values in some records.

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

The module constructs a benign baseline using statistical characteristics such as:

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

The `Flow Packets/s` feature also receives logarithmic tail amplification to better represent extreme traffic-rate deviations.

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

# 🖥️ Sentinel AI Dashboard

The project includes a unified security dashboard called **Sentinel AI**.

The dashboard provides a SOC-style interface for interacting with the implemented modules.

Current dashboard capabilities include:

- Security overview
- System/API status
- Seven-module security pipeline
- DDoS detection interface
- Traffic fingerprinting interface
- Behavioral analytics interface
- Detection results
- Evidence visualization
- Module readiness indicators

Current module status:

```text
Module 1 — DDoS Detection          READY
Module 2 — Traffic Fingerprinting  READY
Module 3 — Behavioral Analytics    READY

Module 4 — Predictive Detection    PLANNED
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
          ┌──────────────┼──────────────┐
          │              │              │
          ▼              ▼              ▼
    DDoS Detection   Fingerprinting   Behavioral
       Module 1        Module 2       Module 3
          │              │              │
          ▼              ▼              ▼
     ML Prediction    Anomaly Score   Behavior Score
          │              │              │
          └──────────────┼──────────────┘
                         ▼
                  Security Dashboard
```

The current prototype uses manually supplied feature values and traffic histories.

It does **not yet perform live packet capture or automatic network-flow extraction**.

---

# 📊 Current Results

The implemented modules have been tested individually and through the integrated backend/dashboard flow.

### Module 1

The five-feature Random Forest model successfully handles:

- Valid benign samples
- Attack-like samples
- Missing features
- Non-numeric values
- NaN values
- Infinite values

### Module 2

Validated against benign and attack-like traffic.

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

### Module 3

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
- scikit-learn
- NumPy
- Pandas

## Machine Learning

- Random Forest
- Statistical anomaly detection
- Behavioral trend analysis

## Development

- Git
- GitHub
- Python virtual environment
- VS Code / compatible IDE

---

# 📁 Dataset

The project uses network-flow data derived from cybersecurity/DDoS traffic datasets.

The local dataset directory contains the working datasets used for experimentation and model development.

Large raw datasets are intentionally **excluded from Git tracking**.

The repository therefore does not require committing multi-gigabyte CSV files.

The current prototype model uses:

```text
miniproject/dataset/balanced_syn.csv
```

for the five-feature DDoS detection experiment.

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
│   │   └── behavioral_module.py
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

The Flask backend currently exposes endpoints for the implemented modules.

## Health Check

```http
GET /health
```

Returns the backend and active DDoS model status.

## DDoS Prediction

```http
POST /predict
```

Accepts the five active DDoS model features and returns the predicted class and confidence.

## Active Model Features

```http
GET /predict/features
```

Returns the features expected by the current DDoS detection model.

## Traffic Fingerprinting

The fingerprinting module provides traffic-anomaly analysis using the configured baseline.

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

---

# ▶️ Running the Project

## 1. Activate the Python environment

From the project root:

```powershell
.\.venv\Scripts\Activate.ps1
```

## 2. Start the backend

```powershell
cd miniproject\backend
python app.py
```

The Flask API runs on:

```text
http://localhost:5000
```

## 3. Start the frontend

Open another terminal:

```powershell
cd miniproject\frontend
npm run dev
```

The React/Vite development server runs on:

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
- Module 4 predictive threat detection is not implemented yet.
- Unified threat scoring is not implemented yet.
- Explainable AI integration is not implemented yet.
- Automated response/enforcement is not implemented yet.
- The current DDoS model is trained on a limited experimental dataset.
- Dataset-based evaluation does not guarantee real-world performance.
- Module 2 provides traffic-behavior fingerprinting rather than guaranteed physical-device identification.

---

# 🔮 Future Development

The next stages extend the three-module prototype into a complete seven-module cybersecurity framework.

## Module 4 — Predictive Threat Detection

Goal:

> Determine whether recent traffic behavior is likely to become a threat in the near future.

The planned module will use temporal machine-learning techniques such as:

- LSTM
- GRU
- Transformer-based sequence models

The final approach will be selected after examining the available temporal structure and avoiding data leakage.

---

## Module 5 — Unified Threat Scoring

The system will combine evidence from multiple modules:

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

This architecture separates the current prototype from the future live-network implementation.

---

# 🔄 Current vs Future System

| Capability | Current Mini-Project | Major Project |
|---|---|---|
| DDoS Detection | ✅ | ✅ |
| Traffic Fingerprinting | ✅ | ✅ |
| Behavioral Analytics | ✅ | ✅ |
| Predictive Detection | Planned | ✅ |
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

The current three-module Sentinel AI prototype establishes the foundation for that seven-layer cybersecurity architecture.