# Mini-Project Testing & Validation

## AI-Powered Multi-Layer Cybersecurity Threat Detection System

This document records the functional validation performed for the mini-project. Testing covers backend APIs, individual security modules, end-to-end threat assessment, frontend integration, invalid-input handling, and safety constraints.

---

## 1. System Architecture Under Test

The mini-project contains seven integrated modules:

1. M1 — DDoS Detection
2. M2 — Traffic Fingerprinting
3. M3 — Behavioral Analytics
4. M4 — Predictive Threat Detection
5. M5 — Unified Threat Scoring
6. M6 — Explainable AI
7. M7 — Controlled Automated Response

Backend API:

`http://127.0.0.1:5000`

Frontend:

Vite + React dashboard

---

## 2. Module Health Validation

| Module | Model / Method | Status |
|---|---|---|
| M1 DDoS Detection | Random Forest | PASS |
| M2 Traffic Fingerprinting | Anomaly-based analysis | PASS |
| M3 Behavioral Analytics | Statistical behavior analysis | PASS |
| M4 Predictive Threat Detection | GRU | PASS |
| M5 Unified Threat Scoring | Weighted scoring | PASS |
| M6 Explainable AI | Rule-based interpretation | PASS |
| M7 Controlled Response | Recommendation layer | PASS |

The dashboard confirmed **7/7 modules ready** and the backend API was reachable.

---

## 3. M1 — DDoS Detection

### Model

Random Forest classifier using five selected traffic features:

- ACK Flag Count
- Init_Win_bytes_forward
- Inbound
- Flow Packets/s
- Destination Port

### Attack Test

Input:

- ACK Flag Count = 1
- Init_Win_bytes_forward = 5840
- Inbound = 1
- Flow Packets/s = 2,000,000
- Destination Port = 19076

Expected:

Attack classification.

Observed:

- Prediction = Attack
- Prediction code = 1
- Confidence = 100%

**Result: PASS**

### Benign Test

Input represented normal DNS-like traffic:

- ACK Flag Count = 0
- Init_Win_bytes_forward = -1
- Inbound = 0
- Flow Packets/s = 191.9846
- Destination Port = 53

Observed:

- Prediction = Benign
- Prediction code = 0
- Confidence = 100%

**Result: PASS**

### Invalid Input Test

A request with missing required features returned HTTP 400 and identified the missing fields.

**Result: PASS**

---

## 4. M2 — Traffic Fingerprinting

M2 compares traffic characteristics against the learned benign profile.

### Normal Traffic Test

A real benign dataset row was supplied.

Observed:

- Anomaly Score = 0
- Classification = Normal
- Feature deviations = 0

**Result: PASS**

### Attack-Like Traffic Test

An intentionally abnormal traffic profile was supplied with:

- High packet rate
- Unusual destination port
- Modified TCP characteristics
- Abnormal initialization window

Observed:

- Anomaly Score = 100
- Classification = Anomalous
- Threshold = 38

**Result: PASS**

### Dataset Evaluation

Recorded evaluation:

- Accuracy = 84.32%
- Precision = 76.47%
- Recall = 99.15%
- F1 Score = 86.35%

Confusion matrix:

- TN = 82
- FP = 36
- FN = 1
- TP = 117

---

## 5. M3 — Behavioral Analytics

M3 evaluates traffic-rate history for escalation, persistence, bursts and trends.

### Normal Behavior

Input:

`[150, 160, 170, 180, 190]`

Observed:

- Average = 170
- Score = 26.52
- Classification = Normal
- Burst = false
- Trend = Increasing
- Persistence = 0

**Result: PASS**

### Escalating Behavior

Input:

`[150, 170, 250, 600, 2000, 8000, 20000]`

Observed:

- Average = 4452.86
- Score = 100
- Classification = High Risk
- Burst = true
- Escalation = 100
- Maximum = 20000
- Persistence = 42.86
- Trend = Increasing

**Result: PASS**

### Invalid Input

A request containing fewer than two observations was rejected with an appropriate validation message.

**Result: PASS**

---

## 6. M4 — Predictive Threat Detection

M4 uses a trained GRU model with:

- 18 input features
- Sequence length = 10
- Prediction horizon = 3
- Classification threshold = 0.5

### Normal Sequence

A stable sequence of ten benign flow observations was supplied.

Observed:

- Prediction = Future Threat Unlikely
- Probability = 27.56%
- Prediction code = 0

**Result: PASS**

### Threat-Like Sequence

An escalating ten-flow sequence was supplied.

Observed:

- Prediction = Future Threat Likely
- Probability = 53.11%
- Prediction code = 1

**Result: PASS**

### Invalid Input

A sequence containing fewer than ten flow observations was rejected.

**Result: PASS**

### Experimental Evaluation

Temporal test split:

- Total sequences = 105
- Normal target = 5
- Future Threat target = 100
- Accuracy = 95.24%
- Precision = 95.24%
- Recall = 100%
- F1 Score = 97.56%
- ROC-AUC = 0.814

These metrics are treated as dataset-specific experimental results because the evaluation split is highly imbalanced.

---

## 7. M5 — Unified Threat Scoring

M5 combines the outputs of M1–M4 using configurable weights.

### Configured Weights

| Component | Weight |
|---|---:|
| DDoS | 0.35 |
| Fingerprint | 0.20 |
| Behavior | 0.25 |
| Prediction | 0.20 |

Thresholds:

- Low = 25
- Medium = 50
- High = 75
- Critical = 90

### High-Risk Test

Input:

- DDoS = 90
- Fingerprint = 72
- Behavior = 85
- Prediction = 78

Calculation:

`90×0.35 + 72×0.20 + 85×0.25 + 78×0.20 = 82.75`

Observed:

- Unified Threat Score = 82.75
- Risk Level = High
- Dominant Module = DDoS Detection

**Result: PASS**

### Low-Risk Test

Input:

- DDoS = 10
- Fingerprint = 5
- Behavior = 15
- Prediction = 20

Calculation:

`10×0.35 + 5×0.20 + 15×0.25 + 20×0.20 = 12.25`

Observed:

- Unified Threat Score = 12.25
- Risk Level = Low
- Dominant Module = Predictive Threat Detection

**Result: PASS**

### Invalid Input

Missing required component score returned an appropriate validation error.

**Result: PASS**

---

## 8. M6 — Explainable AI

M6 provides model-agnostic rule-based explanations based on M1–M5 outputs.

### High-Risk Test

Input unified score:

82.75 — High

Observed explanations included:

- DDoS score 90 — Critical severity
- Behavioral score 85 — High severity
- Prediction score 78 — High severity
- Fingerprint score 72 — Medium severity

The response also identified the strongest indicator and summarized why the overall threat level was high.

**Result: PASS**

### Low-Risk Test

Input unified score:

12.25 — Low

Observed:

- No major threat indicators
- Explanation count = 0
- Dominant threat indicator = None

**Result: PASS**

### Invalid Input

Missing required DDoS score returned an appropriate validation error.

**Result: PASS**

---

## 9. M7 — Controlled Automated Response

M7 converts the unified assessment into a recommended security action.

### Safety Constraint

M7 operates in:

`recommendation_only`

The system does **not** automatically execute firewall rules, IP blocking, network containment, or other real-world security actions.

`automatic_execution = false`

### High-Risk Test

Input:

- Unified score = 82.75
- DDoS = 90
- Fingerprint = 72
- Behavior = 85
- Prediction = 78

Observed:

- Recommended Action = Escalate
- Priority = Critical
- Escalation Required = true
- Dominant Module = DDoS Detection
- Automatic Execution = false
- Safety Level = Security administrator escalation required

**Result: PASS**

### Low-Risk Test

Input:

- Unified score = 12.25
- DDoS = 10
- Fingerprint = 5
- Behavior = 15
- Prediction = 20

Observed:

- Recommended Action = Monitor
- Priority = Low
- Escalation Required = false
- Automatic Execution = false
- Safety Level = No intervention required

**Result: PASS**

### Invalid Input

Missing required component scores returned validation errors identifying the missing fields.

**Result: PASS**

---

## 10. End-to-End Pipeline Validation

### Low-Risk Pipeline

M1–M4 component scores:

- DDoS = 10
- Fingerprint = 5
- Behavior = 15
- Prediction = 20

Pipeline:

`M1–M4 ? M5 ? M6 ? M7`

Observed:

- M5 = 12.25 — Low
- M6 = No major threat indicators
- M7 = Monitor
- Escalation = false
- Automatic execution = false

**Result: PASS**

### High-Risk Pipeline

M1–M4 component scores:

- DDoS = 90
- Fingerprint = 72
- Behavior = 85
- Prediction = 78

Pipeline:

`M1–M4 ? M5 ? M6 ? M7`

Observed:

- M5 = 82.75 — High
- Dominant module = DDoS Detection
- M6 = Multiple threat explanations
- M7 = Escalate
- Priority = Critical
- Escalation = true
- Automatic execution = false

**Result: PASS**

---

## 11. Frontend Integration Validation

The React/Vite frontend was connected successfully to the Flask backend.

Dashboard verification:

- Backend API = Reachable
- API status = Connected
- Modules ready = 7/7
- System status = ONLINE

### Frontend M1 Test

The documented attack sample was entered through the dashboard.

Observed:

- Prediction = Attack
- Confidence = 100%
- Threat Score = 100.00
- Class Code = 1

This confirms the complete path:

`Frontend ? Flask API ? Random Forest Model ? API Response ? Frontend`

**Result: PASS**

M2–M7 dashboard views were also opened and validated using the corresponding module outputs.

---

## 12. Evidence Captured

Screenshots were captured for:

1. Main Security Dashboard
2. M1 DDoS Detection
3. M2 Traffic Fingerprinting
4. M3 Behavioral Analytics
5. M4 Predictive Threat Detection
6. M5 Unified Threat Scoring
7. M6 Explainable AI
8. M7 Controlled Response

These screenshots provide visual evidence of the implemented mini-project functionality.

---

## 13. Final Validation Summary

| Area | Result |
|---|---|
| Backend startup | PASS |
| M1 DDoS Detection | PASS |
| M2 Traffic Fingerprinting | PASS |
| M3 Behavioral Analytics | PASS |
| M4 Predictive Threat Detection | PASS |
| M5 Unified Threat Scoring | PASS |
| M6 Explainable AI | PASS |
| M7 Controlled Response | PASS |
| Invalid input handling | PASS |
| Low-risk end-to-end pipeline | PASS |
| High-risk end-to-end pipeline | PASS |
| Frontend integration | PASS |
| Dashboard module status | 7/7 READY |
| Safety constraint validation | PASS |
| Screenshot evidence | COMPLETE |

---

## 14. Academic Scope and Limitations

This mini-project demonstrates a multi-layer AI-assisted cybersecurity analysis pipeline using trained machine-learning models, behavioral analysis, predictive modeling, unified scoring, explainability and controlled response recommendations.

The current mini-project is **not** presented as a production-grade intrusion prevention system.

Specifically:

- The dashboard does not perform live packet capture.
- M4 uses model-compatible demonstration sequences rather than a live network stream.
- M7 does not automatically block IP addresses or modify firewall rules.
- Experimental metrics are dependent on the selected dataset and evaluation procedure.
- The system should be further validated with real-world traffic and larger datasets before production deployment.

These limitations define the scope of the mini-project and provide a foundation for future major-project expansion.

---

## 15. Future Major-Project Extensions

Potential extensions for the major project include:

- Real-time packet capture
- Streaming network telemetry
- Larger and more diverse datasets
- Online anomaly detection
- Advanced ensemble models
- Real-time dashboards
- Threat intelligence integration
- Secure automated containment with administrator approval
- Historical incident storage
- Alert notification system
- Model monitoring and drift detection
- More extensive adversarial testing
