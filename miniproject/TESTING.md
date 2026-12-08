# Mini-Project Testing & Validation

## 1. Purpose

This document records the validation strategy for the **AI-Powered Multi-Layer Cybersecurity Threat Detection System** mini-project.

The objective is to demonstrate that each implemented security layer can:

- accept its expected input,
- validate invalid input,
- produce a structured result,
- expose a working health/API endpoint where applicable, and
- integrate with the next security layer.

The mini-project is an academic/research prototype. It is not presented as a production network-defense platform.

---

## 2. Test Environment

### Backend

- Python
- Flask
- Flask-CORS
- Scikit-learn
- PyTorch
- Pandas
- NumPy
- Joblib

### Frontend

- React
- Vite
- JavaScript / JSX

### Dataset

- CIC-DDoS2019-derived balanced subset
- File: `miniproject/dataset/balanced_syn.csv`
- 784 rows
- 392 BENIGN
- 392 SYN

### Backend URL

```text
http://127.0.0.1:5000
```

---

# 3. Module Test Matrix

| ID | Module | Test | Expected Result |
|---|---|---|---|
| M1-T01 | DDoS Detection | Valid BENIGN flow | Benign classification |
| M1-T02 | DDoS Detection | Valid SYN flow | Attack classification |
| M1-T03 | DDoS Detection | Missing feature | HTTP 400 validation error |
| M1-T04 | DDoS Detection | Non-numeric/invalid value | HTTP 400 validation error |
| M2-T01 | Fingerprinting | Valid traffic fingerprint | Score and anomaly classification |
| M2-T02 | Fingerprinting | Missing fingerprint feature | HTTP 400 validation error |
| M3-T01 | Behavioral Analytics | Normal traffic sequence | Low/Normal behavioral score |
| M3-T02 | Behavioral Analytics | Escalating traffic sequence | High-risk behavioral score |
| M3-T03 | Behavioral Analytics | Fewer than 2 observations | HTTP 400 validation error |
| M4-T01 | Predictive Detection | 10+ valid flow observations | Future-threat probability/result |
| M4-T02 | Predictive Detection | Fewer than 10 flows | HTTP 400 validation error |
| M5-T01 | Unified Scoring | Valid four-module scores | Unified 0–100 score and risk level |
| M5-T02 | Unified Scoring | Score outside 0–100 | HTTP 400 validation error |
| M6-T01 | Explainable AI | Valid M5 assessment | Human-readable explanations |
| M6-T02 | Explainable AI | Invalid score | HTTP 400 validation error |
| M7-T01 | Controlled Response | Low/medium/high/critical risk | Appropriate recommendation |
| M7-T02 | Controlled Response | Multiple severe indicators | Escalation recommendation |
| M7-T03 | Controlled Response | Any response | No real network action; recommendation-only |

---

# 4. M1 — DDoS Detection Testing

## Endpoint

```text
GET  /health
GET  /predict/samples
POST /predict/sample
POST /predict
POST /predict/features
```

## Validated Features

```text
ACK Flag Count
Init_Win_bytes_forward
Inbound
Flow Packets/s
Destination Port
```

## Test M1-T01 — BENIGN Sample

PowerShell:

```powershell
$body = @{ sample = "benign" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:5000/predict/sample" -Method Post -ContentType "application/json" -Body $body
```

Expected:

```text
classification = Benign
prediction = 0
```

The current project README records successful real-dataset regression testing for a BENIGN sample.

## Test M1-T02 — SYN Sample

```powershell
$body = @{ sample = "attack" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:5000/predict/sample" -Method Post -ContentType "application/json" -Body $body
```

Expected:

```text
classification = Attack
prediction = 1
```

The current project README records successful real-dataset regression testing for a SYN sample.

## Test M1-T03 — Missing Feature Validation

```powershell
$body = @{
    "ACK Flag Count" = 1
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/predict/features" -Method Post -ContentType "application/json" -Body $body
```

Expected:

```text
HTTP 400
Missing required features
```

## Test M1-T04 — Invalid Numeric Value

Send a string such as `"abc"` for a numeric feature.

Expected:

```text
HTTP 400
<feature> must be numeric
```

---

# 5. M2 — Traffic Fingerprinting Testing

## Endpoint

```text
GET  /fingerprint/health
POST /fingerprint
```

## Features

```text
ACK Flag Count
Flow Duration
Total Length of Fwd Packets
Fwd Packet Length Mean
Flow Packets/s
Destination Port
Init_Win_bytes_forward
```

## Test M2-T01 — Valid Fingerprint

Example structure:

```powershell
$body = @{
    "ACK Flag Count" = 0
    "Flow Duration" = 20902.5
    "Total Length of Fwd Packets" = 74
    "Fwd Packet Length Mean" = 74
    "Flow Packets/s" = 10
    "Destination Port" = 80
    "Init_Win_bytes_forward" = 8192
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/fingerprint" -Method Post -ContentType "application/json" -Body $body
```

Expected response contains:

- fingerprint score,
- anomaly classification,
- feature-level deviation information.

## Test M2-T02 — Missing Feature

Remove one of the seven required features.

Expected:

```text
HTTP 400
Missing fingerprint features
```

## Current Validation Result

The project currently documents:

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

---

# 6. M3 — Behavioral Analytics Testing

## Endpoint

```text
GET  /behavior/health
POST /behavior
```

## Test M3-T01 — Normal Sequence

```powershell
$body = @{
    flow_packets_history = @(150,160,170,180,190)
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/behavior" -Method Post -ContentType "application/json" -Body $body
```

Current documented result:

```text
Score: 26.52
Classification: Normal
```

## Test M3-T02 — Attack-Like Escalation

```powershell
$body = @{
    flow_packets_history = @(150,170,250,600,2000,8000,20000)
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/behavior" -Method Post -ContentType "application/json" -Body $body
```

Current documented result:

```text
Score: 100
Classification: High Risk
```

## Test M3-T03 — Invalid Short Sequence

```powershell
$body = @{
    flow_packets_history = @(150)
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/behavior" -Method Post -ContentType "application/json" -Body $body
```

Expected:

```text
HTTP 400
At least two observations are required
```

---

# 7. M4 — Predictive Threat Detection Testing

## Endpoint

```text
GET  /predictive/health
POST /predictive
```

## Input Requirement

The GRU uses:

```text
Sequence length: 10 flows
Features per flow: 18
Prediction horizon: next 3 flows
Threshold: 0.5
```

The 18 features are:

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

## Test M4-T01 — Valid Sequence

Send a JSON object containing:

```text
flow_history = [
    10 or more flow objects,
    each containing all 18 required features
]
```

Expected:

- successful predictive result,
- sequence length reported as 10,
- future-threat probability/result,
- model information.

The implementation uses the latest 10 observations when more than 10 are supplied.

## Test M4-T02 — Insufficient History

Send fewer than 10 flow objects.

Expected:

```text
HTTP 400
At least 10 flow observations are required
```

## Current Experimental Result

The current documented temporal test split contains:

```text
Test sequences: 105
Normal target: 5
Future Threat target: 100
```

Documented GRU metrics:

| Metric | Result |
|---|---:|
| Accuracy | 95.24% |
| Precision | 95.24% |
| Recall | 100.00% |
| F1 | 97.56% |
| ROC-AUC | 0.814 |

Important: the project explicitly treats these as dataset-specific experimental results because the test window is strongly imbalanced.

---

# 8. M5 — Unified Threat Scoring Testing

## Endpoint

```text
GET  /unified-score/health
POST /unified-score
```

## Test M5-T01 — High-Risk Example

Use:

```text
DDoS        = 90
Fingerprint = 72
Behavior    = 85
Prediction  = 78
```

PowerShell:

```powershell
$body = @{
    ddos_score = 90
    fingerprint_score = 72
    behavior_score = 85
    prediction_score = 78
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/unified-score" -Method Post -ContentType "application/json" -Body $body
```

Expected:

```text
Unified Threat Score = 82.75
Risk Level = High
Dominant Module = DDoS Detection
```

Calculation:

```text
90 × 0.35 = 31.50
72 × 0.20 = 14.40
85 × 0.25 = 21.25
78 × 0.20 = 15.60

Total = 82.75
```

## Test M5-T02 — Invalid Score

Send a value such as:

```text
ddos_score = 150
```

Expected:

```text
HTTP 400
Score must be between 0 and 100
```

---

# 9. M6 — Explainable AI Testing

## Endpoint

```text
GET  /explain/health
POST /explain
```

## Test M6-T01 — Explain High-Risk Assessment

Use the M5 result:

```text
Unified score = 82.75
Risk level = High
DDoS = 90
Fingerprint = 72
Behavior = 85
Prediction = 78
```

Expected output contains:

- unified threat score,
- risk level,
- dominant module,
- human-readable summary,
- per-module explanations,
- explanation count.

The implementation is explicitly **model-agnostic rule-based interpretation**. It does not claim to be SHAP or LIME feature attribution.

## Test M6-T02 — Invalid Score

Provide a score outside 0–100.

Expected:

```text
HTTP 400
Validation error
```

---

# 10. M7 — Controlled Response Testing

## Endpoint

```text
GET  /response/health
POST /response
```

## Test M7-T01 — Low Risk

Example:

```text
Unified score = 24
Risk level = Low
```

Expected:

```text
Recommended action = Monitor
Priority = Low
```

## Test M7-T02 — High Risk

Example:

```text
Unified score = 82.75
Risk level = High
```

Expected:

```text
Recommended action = Rate Limit
Priority = High
```

## Test M7-T03 — Critical Risk

Example:

```text
Unified score = 95
Risk level = Critical
```

Expected:

```text
Recommended action = Temporary Block
Priority = Critical
```

## Test M7-T04 — Multiple Severe Indicators

Use severe component scores, for example:

```text
DDoS        >= 90
Behavior    >= 85
Prediction  >= 90
```

Expected:

```text
Recommended action = Escalate
Escalation required = true
```

## Safety Verification

Every M7 response must retain:

```text
execution_mode = recommendation_only
automatic_execution = false
```

Therefore the mini-project does **not** actually:

- block an IP,
- modify a firewall,
- rate-limit a live interface,
- isolate a device,
- or execute network containment.

This is intentional for the mini-project.

---

# 11. Integration Test

The complete logical pipeline is:

```text
Network-Flow Input
       ↓
M1 DDoS Detection
       ↓
M2 Traffic Fingerprinting
       ↓
M3 Behavioral Analytics
       ↓
M4 Predictive Detection
       ↓
M5 Unified Threat Score
       ↓
M6 Explainable AI
       ↓
M7 Controlled Response Recommendation
       ↓
Sentinel AI Dashboard
```

A successful integration demonstration should show:

1. M1 produces an attack/benign assessment.
2. M2 produces a traffic anomaly score.
3. M3 produces a behavioral risk score.
4. M4 produces a future-threat prediction.
5. M5 combines the four scores.
6. M6 explains the resulting risk.
7. M7 recommends an appropriate controlled response.
8. The dashboard displays the resulting security state.

---

# 12. API Health Test

Run these endpoints before the demonstration:

```text
GET /health
GET /fingerprint/health
GET /behavior/health
GET /predictive/health
GET /unified-score/health
GET /explain/health
GET /response/health
```

Expected state:

```text
ready
```

For M7, additionally verify:

```text
execution_mode = recommendation_only
automatic_execution = false
```

---

# 13. Frontend Verification

The Sentinel AI dashboard should be checked for:

- Backend connectivity
- M1 result display
- M2 result display
- M3 result display
- M4 result display
- Unified threat score
- Risk classification
- Explainable AI output
- Recommended response
- Safe recommendation-only M7 state
- No broken API response rendering

The frontend build should complete successfully with:

```powershell
npm run build
```

---

# 14. Evidence to Capture for Mini-Project Demonstration

For the final mini-project report/PPT, capture screenshots of:

### Screenshot 1 — GitHub Repository

Show:

- repository name,
- README,
- project structure,
- seven modules.

### Screenshot 2 — Sentinel AI Dashboard

Show the overall security dashboard.

### Screenshot 3 — M1

Show:

```text
Prediction
Confidence
Threat classification
```

### Screenshot 4 — M2

Show:

```text
Fingerprint score
Anomaly result
Feature deviations
```

### Screenshot 5 — M3

Show:

```text
Behavior score
Normal/Suspicious/High Risk
```

### Screenshot 6 — M4

Show:

```text
Future-threat probability
Prediction result
Sequence information
```

### Screenshot 7 — M5

Show:

```text
Unified Threat Score
Risk Level
Component Scores
Dominant Module
```

### Screenshot 8 — M6

Show:

```text
Explanation
Dominant security indicator
Risk factors
```

### Screenshot 9 — M7

Show:

```text
Recommended Action
Priority
Safety Level
Recommendation-only mode
```

### Screenshot 10 — API Testing

Show successful API responses from the Flask backend.

---

# 15. Current Validation Summary

| Module | Implementation | Validation Evidence |
|---|---|---|
| M1 | Random Forest DDoS classifier | Dataset regression + input validation |
| M2 | Traffic fingerprinting | Accuracy/precision/recall/F1 + validation |
| M3 | Behavioral analytics | Normal and attack-like sequence tests |
| M4 | GRU prediction | Temporal test metrics + validation |
| M5 | Weighted unified scoring | 82.75 high-risk example + validation |
| M6 | Rule-based explainability | Structured explanation output + validation |
| M7 | Controlled response | Risk-to-action logic + recommendation-only safety |

---

# 16. Important Academic Positioning

The mini-project should be presented as:

> **An AI-powered multi-layer cybersecurity threat detection and controlled-response recommendation prototype.**

Do **not** claim that the current mini-project:

- provides universal DDoS detection,
- identifies physical devices with certainty,
- predicts every future attack,
- performs production-grade real-time network defense,
- uses SHAP/LIME explainability,
- or automatically blocks real attackers.

The strongest academic story is the **multi-layer architecture and integration of complementary security signals**, backed by measurable module-level validation.

---

# 17. Next Validation Step

The next practical step is to run the backend and execute the API tests above.

Record the actual outputs for:

```text
M1 → M2 → M3 → M4 → M5 → M6 → M7
```

Then capture the corresponding Sentinel AI dashboard screenshots for the final mini-project report and presentation.
