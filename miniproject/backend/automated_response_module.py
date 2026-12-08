"""
M7 — Automated Response Module

Controlled, non-destructive response decision layer.

M7 does NOT perform real network blocking.
It evaluates the unified threat score and upstream
security evidence, then recommends a controlled action.

Pipeline:
M1 DDoS
    ↓
M2 Fingerprinting
    ↓
M3 Behavioral Analytics
    ↓
M4 Predictive Detection
    ↓
M5 Unified Threat Score
    ↓
M6 Explainable AI
    ↓
M7 Automated Response Decision
"""

from typing import Any, Dict, List


# ============================================================
# RESPONSE THRESHOLDS
# ============================================================

RESPONSE_THRESHOLDS = {
    "Low": 25.0,
    "Medium": 50.0,
    "High": 75.0,
    "Critical": 90.0,
}


# ============================================================
# RESPONSE ACTIONS
# ============================================================

ACTIONS = {
    "Monitor": {
        "priority": "Low",
        "description": "Continue monitoring the traffic without intervention.",
    },
    "Alert": {
        "priority": "Medium",
        "description": "Generate a security alert for further investigation.",
    },
    "Rate Limit": {
        "priority": "High",
        "description": "Recommend controlled rate limiting for suspicious traffic.",
    },
    "Temporary Block": {
        "priority": "Critical",
        "description": "Recommend a temporary block pending security verification.",
    },
    "Escalate": {
        "priority": "Critical",
        "description": "Escalate the incident for security administrator review.",
    },
}


# ============================================================
# VALIDATION HELPERS
# ============================================================

def _validate_score(name: str, value: Any) -> float:
    """
    Validate a security score.

    All scores must be numeric and within 0–100.
    """
    try:
        score = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a numeric value")

    if not 0.0 <= score <= 100.0:
        raise ValueError(f"{name} must be between 0 and 100")

    return score


def _normalize_risk_level(risk_level: Any) -> str:
    """
    Normalize and validate the supplied risk level.
    """
    if not isinstance(risk_level, str):
        raise ValueError("risk_level must be a string")

    normalized = risk_level.strip().capitalize()

    if normalized not in RESPONSE_THRESHOLDS:
        raise ValueError(
            "risk_level must be one of: "
            "Low, Medium, High, Critical"
        )

    return normalized


# ============================================================
# RISK CLASSIFICATION
# ============================================================

def classify_risk(unified_score: float) -> str:
    """
    Convert the unified threat score into a risk level.

    < 50       -> Low
    50–74.99   -> Medium
    75–89.99   -> High
    >= 90      -> Critical
    """

    unified_score = _validate_score(
        "unified_threat_score",
        unified_score
    )

    if unified_score >= 90.0:
        return "Critical"

    if unified_score >= 75.0:
        return "High"

    if unified_score >= 50.0:
        return "Medium"

    return "Low"


# ============================================================
# RESPONSE DECISION
# ============================================================

def determine_response(
    unified_threat_score: Any,
    risk_level: Any,
    ddos_score: Any,
    fingerprint_score: Any,
    behavior_score: Any,
    prediction_score: Any,
    dominant_module: str = "",
    explanation_summary: str = "",
) -> Dict[str, Any]:
    """
    Determine a controlled security response.

    This function only produces a response recommendation.
    It does not execute blocking, firewall, or network actions.
    """

    unified_score = _validate_score(
        "unified_threat_score",
        unified_threat_score
    )

    ddos = _validate_score(
        "ddos_score",
        ddos_score
    )

    fingerprint = _validate_score(
        "fingerprint_score",
        fingerprint_score
    )

    behavior = _validate_score(
        "behavior_score",
        behavior_score
    )

    prediction = _validate_score(
        "prediction_score",
        prediction_score
    )

    normalized_risk = _normalize_risk_level(risk_level)

    # --------------------------------------------------------
    # Verify that the supplied risk level agrees with score.
    # --------------------------------------------------------

    calculated_risk = classify_risk(unified_score)

    if normalized_risk != calculated_risk:
        normalized_risk = calculated_risk

    # --------------------------------------------------------
    # Determine primary response.
    # --------------------------------------------------------

    if normalized_risk == "Critical":
        action = "Temporary Block"

    elif normalized_risk == "High":
        action = "Rate Limit"

    elif normalized_risk == "Medium":
        action = "Alert"

    else:
        action = "Monitor"

    # --------------------------------------------------------
    # Additional escalation conditions.
    # --------------------------------------------------------

    escalation_reasons: List[str] = []

    if ddos >= 90.0:
        escalation_reasons.append(
            "Critical DDoS threat score"
        )

    if behavior >= 85.0:
        escalation_reasons.append(
            "Severe behavioral anomaly"
        )

    if prediction >= 90.0:
        escalation_reasons.append(
            "Very high predicted future threat"
        )

    if fingerprint >= 85.0:
        escalation_reasons.append(
            "Severe traffic fingerprint anomaly"
        )

    # If multiple severe indicators exist, escalate.
    if len(escalation_reasons) >= 2:
        action = "Escalate"

    # --------------------------------------------------------
    # Human-readable safety statement.
    # --------------------------------------------------------

    if action == "Monitor":
        safety_level = "No intervention required"

    elif action == "Alert":
        safety_level = "Human review recommended"

    elif action == "Rate Limit":
        safety_level = "Controlled mitigation recommended"

    elif action == "Temporary Block":
        safety_level = "Temporary containment recommended"

    else:
        safety_level = "Security administrator escalation required"

    # --------------------------------------------------------
    # Build response.
    # --------------------------------------------------------

    action_details = ACTIONS[action]

    return {
        "module": "Automated Response",
        "status": "success",
        "risk_level": normalized_risk,
        "unified_threat_score": round(unified_score, 2),
        "recommended_action": action,
        "priority": action_details["priority"],
        "action_description": action_details["description"],
        "safety_level": safety_level,
        "execution_mode": "recommendation_only",
        "automatic_execution": False,
        "escalation_required": action == "Escalate",
        "escalation_reasons": escalation_reasons,
        "dominant_module": dominant_module,
        "explanation_summary": explanation_summary,
        "component_scores": {
            "ddos": round(ddos, 2),
            "fingerprint": round(fingerprint, 2),
            "behavior": round(behavior, 2),
            "prediction": round(prediction, 2),
        },
    }


# ============================================================
# HEALTH CHECK
# ============================================================

def automated_response_health() -> Dict[str, Any]:
    """
    Return M7 module health information.
    """

    return {
        "module": "Automated Response",
        "status": "ready",
        "version": "v1",
        "execution_mode": "recommendation_only",
        "automatic_execution": False,
        "supported_actions": list(ACTIONS.keys()),
        "description": (
            "Controlled automated response decision layer "
            "based on unified threat assessment."
        ),
    }