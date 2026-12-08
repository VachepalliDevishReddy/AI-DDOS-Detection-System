# AI-Powered Multi-Layer Cybersecurity Threat Detection System

An AI-powered cybersecurity prototype designed to analyze network-flow traffic through multiple complementary security-analysis layers.

The current mini-project implements:

1. **DDoS Detection**
2. **Device/Traffic Fingerprinting**
3. **Behavioral Analytics**
4. **Predictive Threat Detection**
5. **Unified Threat Scoring**
6. **Explainable AI**
7. **Controlled Automated Response**

The system exposes these capabilities through a **Flask REST API** and a **Sentinel AI React dashboard**.

Explainable AI and controlled automated response are now implemented as recommendation-oriented security layers.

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
- [Module 5 — Unified Threat Scoring](#module-5--unified-threat-scoring)
- [Module 6 — Explainable AI](#module-6--explainable-ai)
- [Module 7 — Controlled Automated Response](#module-7--controlled-automated-response)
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

Modern networks continuously generate large amounts of traffic, making it difficult to identify malicious activity using a single detection mechanism.

A robust cybersecurity architecture should combine multiple forms of evidence, including:

- Network-flow classification
- Traffic anomaly analysis
- Behavioral changes
- Temporal traffic patterns
- Near-future threat prediction
- Overall threat severity
- Evidence from multiple independent security signals

This project develops a modular **AI-powered multi-layer cybersecurity threat detection system** in which each module has a specific responsibility.

The current mini-project contains **seven integrated security layers**, covering detection, traffic analysis, prediction, scoring, explainability and controlled response.

### Layer 1 — DDoS Detection

Uses a trained **Random Forest classifier** to classify network-flow traffic as:

- `Benign`
- `Attack`

The current implementation uses five validated network-flow features.

### Layer 2 — Device/Traffic Fingerprinting

Analyzes selected network-flow characteristics against a benign traffic baseline.

The module produces:

- Traffic fingerprint score
- Anomaly classification
- Feature-level deviation information

The module represents **traffic-behavior fingerprinting** and does not claim to uniquely identify a physical device.

### Layer 3 — Behavioral Analytics

Analyzes a sequence of traffic-rate observations to identify:

- Increasing traffic trends
- Sudden bursts
- Persistent high traffic
- Escalation patterns

The resulting classification is:

- `Normal`
- `Suspicious`
- `High Risk`

### Layer 4 — Predictive Threat Detection

Uses a **GRU-based temporal neural network** to analyze recent network-flow sequences.

The current model:

- Uses the previous **10 traffic flows**
- Uses **18 traffic features**
- Predicts whether a threat is likely within the **next 3 flows**
- Produces a future-threat probability
- Uses `0.5` as the prediction threshold

### Layer 5 — Unified Threat Scoring

Combines the four upstream security scores into a single normalized **0–100 Unified Threat Score**.

The current scoring layer considers:

- DDoS detection score
- Fingerprinting anomaly score
- Behavioral risk score
- Predictive threat score

It produces:

- Unified threat score
- Risk level
- Module scores
- Weighted contributions
- Dominant risk module
- Human-readable risk factors

> **Important:** M5 currently receives the outputs of M1–M4 as scoring inputs. It does not independently execute the four upstream modules.

---

# 🎯 Problem Statement

A single network classifier can identify specific attack-like traffic patterns, but it does not provide a complete security assessment.

For example, a traffic flow may:

- Appear abnormal compared with normal traffic
- Show an increasing traffic pattern
- Have a high predicted future-threat probability
- Receive a high DDoS detection score

These signals provide different perspectives on the same traffic.

The objective of this project is therefore to develop a modular cybersecurity framework that progressively combines:

```text
Network Traffic
       ↓
DDoS Detection
       ↓
Traffic Fingerprinting
       ↓
Behavioral Analysis
       ↓
Predictive Threat Detection
       ↓
Unified Threat Assessment
       ↓
Future Explainable AI
       ↓
Future Controlled Response
```

The seven security layers are currently implemented, with M7 operating in recommendation-only mode.

---

# 🎯 Project Objectives

### Objective 1 — Detect attack-like traffic

Use machine learning to classify network flows as benign or attack-like.

### Objective 2 — Analyze traffic characteristics

Compare observed traffic behavior with a benign baseline.

### Objective 3 — Detect behavioral changes

Identify trends, bursts, persistence and escalation in traffic-rate sequences.

### Objective 4 — Predict near-future threats

Use a temporal GRU model to estimate whether a threat is likely within the next few flows.

### Objective 5 — Combine security evidence

Fuse the outputs of Modules 1–4 into a unified threat score.

### Objective 6 — Provide security visibility

Expose the analysis through REST APIs and the Sentinel AI dashboard.

### Objective 7 — Extend toward explainable security

Prepare the architecture for future explainable AI and controlled automated response.

---

# 🧩 Current Implementation

| Module | Purpose | Status |
|---|---|---|
| M1 — DDoS Detection | Attack/Benign classification | ✅ Implemented |
| M2 — Traffic Fingerprinting | Anomaly analysis against benign baseline | ✅ Implemented |
| M3 — Behavioral Analytics | Traffic behavior analysis | ✅ Implemented |
| M4 — Predictive Threat Detection | Near-future threat prediction | ✅ Implemented |
| M5 — Unified Threat Scoring | Multi-signal threat assessment | ✅ Implemented |
| M6 — Explainable AI | Explain security decisions | ✅ Implemented |
| M7 — Automated Response | Controlled response recommendations | ✅ Implemented |

---

# 🛡️ Module 1 — DDoS Detection

## Purpose

The first module provides binary network-flow classification.

### Output

```text
Benign
Attack
```

### Model

**Random Forest Classifier**

### Current Features

The deployed five-feature model uses:

1. `ACK Flag Count`
2. `Init_Win_bytes_forward`
3. `Inbound`
4. `Flow Packets/s`
5. `Destination Port`

The project intentionally uses the validated five-feature model rather than fabricating unavailable feature values.

### Data Preparation

The dataset contains:

- 392 BENIGN flows
- 392 SYN flows
- 784 total flows

Rows with invalid or missing `Flow Packets/s` values are excluded during the M1 training pipeline.

After preprocessing:

- BENIGN: 381
- SYN: 350
- Total usable rows: 731

### Model Artifact

```text
miniproject/backend/ddos_rf_model_5feature.pkl
```

### API

```text
POST /predict
POST /predict/features
POST /predict/sample
GET  /predict/samples
GET  /health
```

---

# 🧬 Module 2 — Device/Traffic Fingerprinting

## Purpose

The fingerprinting module identifies whether the observed traffic behavior is consistent with a benign traffic baseline.

It is important to distinguish this from physical device identification.

> The current module performs **traffic-behavior fingerprinting**, not guaranteed physical device identity.

### Features

The module uses seven traffic-flow characteristics:

1. `ACK Flag Count`
2. `Flow Duration`
3. `Total Length of Fwd Packets`
4. `Fwd Packet Length Mean`
5. `Flow Packets/s`
6. `Destination Port`
7. `Init_Win_bytes_forward`

### Method

The baseline is derived from benign traffic using:

- Median
- Q25
- Q75
- IQR

The module then applies:

- Weighted feature deviation
- Severity amplification
- Traffic-rate tail amplification
- Normalized anomaly scoring

### Score

The fingerprint score ranges from:

```text
0 – 100
```

Current anomaly threshold:

```text
38
```

### Classification

```text
Score < 38  → Normal
Score ≥ 38  → Anomalous
```

### Validation Results

Current validation results:

| Metric | Result |
|---|---:|
| Accuracy | 84.32% |
| Precision | 76.47% |
| Recall | 99.15% |
| F1 Score | 86.35% |

Confusion matrix:

```text
TN = 82
FP = 36
FN = 1
TP = 117
```

### Implementation

```text
miniproject/backend/fingerprint_module.py
```

### API

```text
POST /fingerprint
GET  /fingerprint/health
```

---

# 📈 Module 3 — Behavioral Analytics

## Purpose

Behavioral Analytics analyzes a sequence of traffic-rate observations instead of examining only one flow.

The module evaluates:

- Trend
- Burst activity
- Persistence
- Escalation
- Average traffic rate
- Maximum traffic rate

### Behavioral Score

The score ranges from:

```text
0 – 100
```

### Thresholds

```text
< 50       → Normal
50 – 74.99 → Suspicious
≥ 75       → High Risk
```

### Example Normal Sequence

```text
[150, 160, 170, 180, 190]
```

Result:

```text
Score: 26.52
Classification: Normal
```

### Example Attack-Like Sequence

```text
[150, 170, 250, 600, 2000, 8000, 20000]
```

Result:

```text
Score: 100
Classification: High Risk
```

### Implementation

```text
miniproject/backend/behavioral_module.py
```

### API

```text
POST /behavior
GET  /behavior/health
```

---

# 🔮 Module 4 — Predictive Threat Detection

## Purpose

The predictive module answers:

> **Based on the recent traffic sequence, is the traffic likely to become a threat soon?**

### Model

**PyTorch GRU**

### Input

The model receives:

```text
Previous 10 traffic flows
```

Each flow contains 18 features.

### Features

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

The traffic label is **not used as an input feature**.

### Prediction Target

The model predicts whether a threat will occur within the:

```text
Next 3 flows
```

A target is positive when at least one of the next three flows is attack-like.

### Model Configuration

```text
Model: GRU
Sequence length: 10
Prediction horizon: 3 flows
Hidden size: 32
Layers: 1
Dropout: 0.0
Threshold: 0.5
```

### Test Results

Current temporal test split:

```text
Test sequences: 105
Normal target: 5
Future Threat target: 100
```

GRU results:

| Metric | Result |
|---|---:|
| Accuracy | 95.24% |
| Precision | 95.24% |
| Recall | 100.00% |
| F1 Score | 97.56% |
| ROC-AUC | 0.814 |

Confusion matrix:

```text
[[0, 5],
 [0, 100]]
```

### Important Evaluation Caveat

The test window contains a very strong future-threat imbalance.

The GRU predicted every test sequence as future threat.

Therefore, the reported **95.24% accuracy must not be interpreted as proof of broad real-world generalization**.

A persistence baseline was also evaluated:

| Metric | Persistence |
|---|---:|
| Accuracy | 86.09% |
| Precision | 98.94% |
| Recall | 86.11% |
| F1 Score | 92.08% |
| ROC-AUC | 0.859 |

The GRU improved accuracy, recall and F1 in this experiment, while the persistence baseline produced a higher ROC-AUC.

The results are therefore treated as **dataset-specific experimental results**, not production-level predictive performance.

### Artifacts

```text
miniproject/backend/predictive_module.py
miniproject/backend/predictive_threat_gru.pt
miniproject/backend/predictive_threat_scaler.pkl
miniproject/backend/predictive_threat_metrics.json
miniproject/backend/train_predictive_model.py
```

### API

```text
POST /predictive
GET  /predictive/health
```

---

# ⚖️ Module 5 — Unified Threat Scoring

## Purpose

M5 converts multiple security signals into a single normalized threat assessment.

The scoring layer accepts four scores:

```text
DDoS Score
Fingerprint Score
Behavior Score
Prediction Score
```

Each score must be between:

```text
0 – 100
```

## Scoring Weights

| Module | Weight |
|---|---:|
| DDoS Detection | 35% |
| Fingerprinting | 20% |
| Behavioral Analytics | 25% |
| Predictive Threat Detection | 20% |

The unified score is calculated as:

```text
Unified Score =
    DDoS × 0.35
  + Fingerprint × 0.20
  + Behavior × 0.25
  + Prediction × 0.20
```

## Risk Classification

The current implementation classifies the final score as:

| Unified Score | Risk Level |
|---:|---|
| `< 50` | Low |
| `50 – 74.99` | Medium |
| `75 – 89.99` | High |
| `≥ 90` | Critical |

## Example

Input:

```text
DDoS         = 90
Fingerprint  = 72
Behavior     = 85
Prediction   = 78
```

Weighted calculation:

```text
90 × 0.35 = 31.50
72 × 0.20 = 14.40
85 × 0.25 = 21.25
78 × 0.20 = 15.60
```

Final:

```text
Unified Threat Score = 82.75
Risk Level            = High
Dominant Module       = DDoS Detection
```

### Risk Factors

The module also generates human-readable factors such as:

```text
Strong DDoS attack evidence
Abnormal traffic fingerprint
Strong behavioral escalation
High predicted future threat
```

### Implementation

```text
miniproject/backend/unified_scoring_module.py
```

### API

```text
POST /unified-score
GET  /unified-score/health
```

### Validation

The module validates:

- Required fields
- Numeric values
- Finite values
- Score range `0–100`
- Weight consistency

Invalid scores are rejected rather than silently accepted.

---

# 🧠 Module 6 — Explainable AI

## Purpose

M6 translates the upstream security assessment into human-readable evidence. It explains:

- The unified threat score
- The assigned risk level
- The strongest contributing module
- Important upstream indicators
- Why the current risk classification was assigned

### Method

The current implementation uses **model-agnostic rule-based interpretation**. It is intentionally not presented as SHAP, LIME, or neural-network feature attribution.

### Inputs

M6 interprets the M5 assessment together with the component scores from:

```text
M1 DDoS
M2 Fingerprinting
M3 Behavioral Analytics
M4 Predictive Detection
M5 Unified Threat Score
```

### Output

The module produces:

- Human-readable explanation summary
- Per-module explanations
- Severity labels
- Dominant module
- Risk context

### Implementation

```text
miniproject/backend/explainable_ai_module.py
```

### API

```text
POST /explain
GET  /explain/health
```

### Important Limitation

M6 provides rule-based security interpretation rather than mathematical feature attribution from the underlying ML models.

---

# 🛡️ Module 7 — Controlled Automated Response

## Purpose

M7 converts the unified security assessment into a controlled response recommendation.

The current implementation is deliberately **recommendation-only**. It does not execute firewall rules, IP blocking, rate limiting or other network containment actions.

### Response Logic

| Risk Level | Recommended Action | Priority |
|---|---|---|
| Low | Monitor | Low |
| Medium | Alert | Medium |
| High | Rate Limit | High |
| Critical | Temporary Block | Critical |

When multiple severe security indicators are simultaneously present, M7 can recommend **Escalate** for security-administrator review.

### Safety Model

Every response includes:

- Recommended action
- Priority
- Safety level
- Escalation requirement
- Escalation reasons
- Dominant module
- Component scores
- Execution mode

The execution mode is currently:

```text
recommendation_only
```

and:

```text
automatic_execution = false
```

### Implementation

```text
miniproject/backend/automated_response_module.py
```

### API

```text
POST /response
GET  /response/health
```

### Important Limitation

M7 recommends controlled defensive actions but does **not** perform real network blocking or automatic containment.

---

---

# 🖥️ Sentinel AI Dashboard

The project includes a React-based cybersecurity monitoring interface branded:

## Sentinel AI

The dashboard is designed as a SOC-style security interface.

Current dashboard capabilities include visualization of the implemented security modules and their results.

The dashboard exposes the complete implemented analysis pipeline:

```text
M1 DDoS Detection
M2 Fingerprinting
M3 Behavioral Analytics
M4 Predictive Threat Detection
M5 Unified Threat Score
M6 Explainable AI
M7 Automated Response
```

Current dashboard capabilities also include:

```text
M6 Explainable AI
M7 Automated Response
```

M7 is displayed as a recommendation-only response layer. No real network containment action is executed.

---

# 🏗️ Current System Architecture

The current implemented architecture is:

```text
                 Network-Flow Data
                        │
                        ▼
              ┌───────────────────┐
              │ M1 DDoS Detection │
              │   Random Forest   │
              └─────────┬─────────┘
                        │
                        ▼
            ┌──────────────────────┐
            │ M2 Traffic           │
            │ Fingerprinting       │
            └──────────┬───────────┘
                       │
                       ▼
            ┌──────────────────────┐
            │ M3 Behavioral        │
            │ Analytics             │
            └──────────┬───────────┘
                       │
                       ▼
            ┌──────────────────────┐
            │ M4 Predictive        │
            │ Threat Detection     │
            │       GRU            │
            └──────────┬───────────┘
                       │
                       ▼
            ┌──────────────────────┐
            │ M5 Unified Threat    │
            │ Scoring              │
            └──────────┬───────────┘
                       │
                       ▼
            ┌──────────────────────┐
            │ M6 Explainable AI    │
            └──────────┬───────────┘
                       │
                       ▼
            ┌──────────────────────┐
            │ M7 Controlled        │
            │ Response             │
            └──────────┬───────────┘
                       │
                       ▼
                Sentinel AI
                 Dashboard
```

M5's scoring API accepts the outputs of M1–M4 as normalized scores.

---

# 📊 Current Results

### M1 — DDoS Detection

The deployed five-feature Random Forest model successfully classifies tested benign and SYN traffic samples.

Real dataset regression testing confirmed:

```text
BENIGN sample → Benign
SYN sample    → Attack
```

Input validation also rejects:

- Missing features
- Non-numeric values
- NaN
- Infinity

### M2 — Fingerprinting

```text
Accuracy:  84.32%
Precision: 76.47%
Recall:    99.15%
F1:        86.35%
Threshold: 38
```

### M3 — Behavioral Analytics

Normal sequence:

```text
Score: 26.52
Classification: Normal
```

Attack-like sequence:

```text
Score: 100
Classification: High Risk
```

### M4 — Predictive Threat Detection

```text
Accuracy: 95.24%
Precision: 95.24%
Recall: 100%
F1: 97.56%
ROC-AUC: 0.814
```

These results are dataset-specific because of the strong test-set imbalance.

### M5 — Unified Threat Scoring

Example:

```text
Input:
DDoS        = 90
Fingerprint = 72
Behavior    = 85
Prediction  = 78

Unified Score = 82.75
Risk Level    = High
```

The M5 API and health endpoint have been successfully tested.

---

# 🧰 Technology Stack

## Backend

- Python
- Flask
- Flask-CORS

## Machine Learning

- Scikit-learn
- Random Forest
- PyTorch
- GRU
- Joblib

## Data Processing

- Pandas
- NumPy

## Frontend

- React
- JavaScript / JSX
- CSS
- Vite

## Development

- VS Code
- Jupyter Notebook
- Git
- GitHub

---

# 📂 Dataset

The project uses a balanced subset derived from the **CIC-DDoS2019** network-traffic dataset.

Current dataset:

```text
miniproject/dataset/balanced_syn.csv
```

### Dataset Size

```text
Rows: 784
Columns: 88
```

Class distribution:

```text
BENIGN = 392
Syn    = 392
```

### Timestamp Range

```text
2018-12-01 13:30:30.741913
        →
2018-12-01 13:34:26.594766
```

The dataset contains network-flow features including:

- Flow duration
- Packet counts
- Packet lengths
- Traffic rates
- Inter-arrival statistics
- TCP flags
- Window statistics
- Ports
- Directional traffic information

The CSV is not modified by the application.

---

# 📁 Project Structure

```text
AI-DDOS-Detection-System/
│
├── .gitignore
├── README.md
│
├── miniproject/
│   │
│   ├── dataset/
│   │   └── balanced_syn.csv
│   │
│   ├── backend/
│   │   ├── app.py
│   │   ├── ddos_rf_model_5feature.pkl
│   │   ├── train_ddos_5feature_model.py
│   │   │
│   │   ├── fingerprint_module.py
│   │   │
│   │   ├── behavioral_module.py
│   │   │
│   │   ├── predictive_module.py
│   │   ├── train_predictive_model.py
│   │   ├── predictive_threat_gru.pt
│   │   ├── predictive_threat_scaler.pkl
│   │   ├── predictive_threat_metrics.json
│   │   │
│   │   ├── unified_scoring_module.py
│   │   ├── explainable_ai_module.py
│   │   └── automated_response_module.py
│   │
│   └── frontend/
│       ├── src/
│       │   ├── App.jsx
│       │   └── App.css
│       ├── package.json
│       └── ...
│
└── .venv/
```

Generated Python cache files such as `__pycache__/` are excluded through `.gitignore`.

---

# 🔌 API Documentation

The Flask backend currently exposes:

## General Health

```text
GET /health
```

## M1 — DDoS Detection

```text
POST /predict
POST /predict/features
POST /predict/sample
GET  /predict/samples
```

## M2 — Fingerprinting

```text
POST /fingerprint
GET  /fingerprint/health
```

## M3 — Behavioral Analytics

```text
POST /behavior
GET  /behavior/health
```

## M4 — Predictive Threat Detection

```text
POST /predictive
GET  /predictive/health
```

## M5 — Unified Threat Scoring

```text
POST /unified-score
GET  /unified-score/health
```

## M6 — Explainable AI

```text
POST /explain
GET  /explain/health
```

## M7 — Controlled Automated Response

```text
POST /response
GET  /response/health
```

## Metrics

```text
GET /metrics
```

---

# ▶️ Running the Project

## 1. Activate the Project Environment

From the project root:

```powershell
.\.venv\Scripts\Activate.ps1
```

Alternatively, the backend can be started directly with the project interpreter.

## 2. Start the Flask Backend

```powershell
cd "C:\Users\devis\OneDrive\Desktop\AI-DDOS-Detection-System\miniproject\backend"
..\..\.venv\Scripts\python.exe app.py
```

The backend runs on:

```text
http://127.0.0.1:5000
```

## 3. Start the React Dashboard

Open another terminal:

```powershell
cd "C:\Users\devis\OneDrive\Desktop\AI-DDOS-Detection-System\miniproject\frontend"
npm run dev
```

Vite will provide the local frontend address.

---

# ⚠️ Current Limitations

The current implementation is a **research/academic prototype**, not a production network-defense system.

### 1. Offline Flow Dataset

The current system operates on network-flow records rather than directly capturing packets from a live interface.

### 2. No Automatic Flow Generation

Live packets are not yet automatically converted into the feature vectors required by the models.

### 3. M1 Dataset Scope

The current DDoS model is trained around the available balanced BENIGN/SYN subset.

It should not be interpreted as a universal detector for every DDoS attack type.

### 4. M2 Fingerprinting

The fingerprinting module describes traffic behavior relative to a benign baseline.

It does not guarantee physical device identification.

### 5. M3 Behavioral Analytics

The current behavioral module uses traffic-rate sequences supplied to the API.

It does not yet maintain a persistent live stream of network behavior.

### 6. M4 Predictive Model

The current predictive evaluation has a highly imbalanced temporal test window.

Therefore the reported accuracy should not be treated as production-level generalization.

### 7. M5 Unified Scoring

The current M5 implementation is a weighted scoring engine.

Its weights are configurable constants rather than learned automatically from a large real-world security dataset.

### 8. M6 Explainability

M6 uses model-agnostic rule-based interpretation rather than SHAP/LIME feature attribution.

### 9. M7 Response Execution

M7 is recommendation-only. It does not currently perform real firewall blocking, rate limiting, IP isolation or other network containment.

---

# 🚀 Future Development

The project is designed to evolve into a larger cybersecurity platform.

The current mini-project now implements M1–M7 as an integrated analysis and controlled-response pipeline. The major-project work will focus on moving the same architecture toward live network monitoring and safe real-time operation.

## Live Network Monitoring

The major project will move from static flow records toward:

```text
Live Network Interface
        ↓
Packet Capture
        ↓
Flow Generation
        ↓
Feature Extraction
        ↓
M1–M7
        ↓
Unified Threat Assessment
        ↓
Real-Time Dashboard
        ↓
Controlled Response
```

Future work includes:

- Live packet capture
- Automatic flow generation
- Automatic feature extraction
- Persistent behavioral monitoring
- Larger and more diverse attack datasets
- Stronger predictive-model validation
- Production-grade response controls
- Security event logging and audit trails

---

# 🏗️ Major Project Architecture

The planned major-project architecture is:

```text
                Live Network Interface
                         │
                         ▼
                 Packet Capture
                         │
                         ▼
                Flow Generation
                         │
                         ▼
              Automatic Feature
                  Extraction
                         │
                         ▼
              ┌─────────────────────┐
              │ M1 DDoS Detection   │
              └──────────┬──────────┘
                         │
              ┌──────────▼──────────┐
              │ M2 Fingerprinting   │
              └──────────┬──────────┘
                         │
              ┌──────────▼──────────┐
              │ M3 Behavioral       │
              │    Analytics        │
              └──────────┬──────────┘
                         │
              ┌──────────▼──────────┐
              │ M4 Prediction       │
              └──────────┬──────────┘
                         │
              ┌──────────▼──────────┐
              │ M5 Threat Scoring   │
              └──────────┬──────────┘
                         │
              ┌──────────▼──────────┐
              │ M6 Explainable AI  │
              └──────────┬──────────┘
                         │
              ┌──────────▼──────────┐
              │ M7 Response        │
              └──────────┬──────────┘
                         │
                         ▼
                 Sentinel AI
                Security Center
```

---

# 🔄 Current vs Future System

| Capability | Current Mini-Project | Major Project |
|---|---|---|
| Offline flow dataset | ✅ | ✅ |
| M1 DDoS Detection | ✅ | ✅ |
| M2 Fingerprinting | ✅ | ✅ |
| M3 Behavioral Analytics | ✅ | ✅ |
| M4 Predictive Detection | ✅ | ✅ |
| M5 Unified Threat Scoring | ✅ | ✅ |
| M6 Explainable AI | ✅ | ✅ |
| M7 Automated Response | ✅ Recommendation-only | Planned controlled execution |
| Live packet capture | ❌ | Planned |
| Automatic feature extraction | ❌ | Planned |
| Real-time monitoring | Partial dashboard | Planned |
| Controlled network response | Recommendation-only | Planned |

---

# 👥 Team

### Vachepalli Devish Reddy

CSE  
Vardhaman College of Engineering

### Chagarla Usha Sri

CSE  
Vardhaman College of Engineering

### Pothuganti Venkata Sai Athresh

CSE  
Vardhaman College of Engineering

---

# 🎯 Project Goal

The long-term goal is to evolve the prototype from a single attack classifier into a **multi-layer cybersecurity intelligence platform**.

The intended progression is:

```text
Detect
  ↓
Analyze
  ↓
Understand
  ↓
Predict
  ↓
Score
  ↓
Explain
  ↓
Respond
```

The current implementation has successfully established all seven stages:

```text
M1 → DDoS Detection
M2 → Traffic Fingerprinting
M3 → Behavioral Analytics
M4 → Predictive Threat Detection
M5 → Unified Threat Scoring
M6 → Explainable AI
M7 → Controlled Automated Response
```

M7 currently operates in recommendation-only mode, providing a safe foundation for future controlled response execution.

This incremental architecture allows each security capability to be independently tested before being incorporated into a larger real-time cybersecurity system.