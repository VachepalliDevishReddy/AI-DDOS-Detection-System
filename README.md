# AI-Powered Multi-Layer Cybersecurity Threat Detection System

An AI-powered cybersecurity prototype designed to detect DDoS/attack-like network traffic, identify anomalous traffic patterns, analyze behavioral changes, predict near-future threats, and combine multiple security signals into a unified threat assessment.

The project is being developed incrementally. The current mini-project implementation contains **five integrated security modules** with a unified **Sentinel AI** security dashboard. Explainable AI and automated response modules are planned as part of the major-project extension.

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
- Overall threat severity
- Appropriate defensive actions

This project proposes a **multi-layer AI-powered cybersecurity threat detection system** that progressively combines multiple security-analysis techniques.

The current prototype contains five integrated layers:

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

### Layer 5 — Unified Threat Scoring

Combines the outputs of Modules 1–4 into a single **0–100 Unified Threat Score**.

The module considers:

- DDoS detection evidence
- Traffic fingerprint anomaly
- Behavioral risk
- Future threat probability

It then produces:

- Unified threat score
- Risk level
- Module contributions
- Dominant risk module
- Risk factors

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