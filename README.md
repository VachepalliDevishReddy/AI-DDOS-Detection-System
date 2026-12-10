# 🛡️ AI-Powered Multi-Layer Cybersecurity Threat Detection System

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

> Explainable AI and controlled automated response are now implemented as recommendation-oriented security layers.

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

## 🔍 Project Overview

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

The current mini-project contains **seven integrated security layers**, covering detection, traffic analysis, prediction, scoring, explainability, and controlled response.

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

## 🎯 Problem Statement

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
Explainable AI
       ↓
Controlled Response Recommendation
