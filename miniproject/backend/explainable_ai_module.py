import math


MODULE_NAME = "Explainable AI"
MODEL_VERSION = "v1"


# ============================================================
# VALIDATION
# ============================================================

def _safe_score(value, field_name):
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be numeric")

    if value is None:
        raise ValueError(f"{field_name} is required")

    try:
        numeric_value = float(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{field_name} must be numeric") from error

    if not math.isfinite(numeric_value):
        raise ValueError(f"{field_name} must be a finite number")

    if numeric_value < 0 or numeric_value > 100:
        raise ValueError(
            f"{field_name} must be between 0 and 100"
        )

    return numeric_value


# ============================================================
# MODULE INTERPRETATION
# ============================================================

def _explain_ddos(score):
    if score >= 90:
        return {
            "module": "DDoS Detection",
            "score": round(score, 2),
            "severity": "Critical",
            "reason": (
                "The DDoS detection model produced very strong "
                "evidence of attack traffic."
            )
        }

    if score >= 75:
        return {
            "module": "DDoS Detection",
            "score": round(score, 2),
            "severity": "High",
            "reason": (
                "The DDoS detection model identified strong "
                "attack-like traffic characteristics."
            )
        }

    if score >= 50:
        return {
            "module": "DDoS Detection",
            "score": round(score, 2),
            "severity": "Medium",
            "reason": (
                "The DDoS detection model identified elevated "
                "attack-related characteristics."
            )
        }

    if score >= 25:
        return {
            "module": "DDoS Detection",
            "score": round(score, 2),
            "severity": "Low",
            "reason": (
                "The DDoS detection model identified some "
                "weak attack-related indicators."
            )
        }

    return None


def _explain_fingerprint(score):
    if score >= 75:
        return {
            "module": "Fingerprinting",
            "score": round(score, 2),
            "severity": "High",
            "reason": (
                "The traffic fingerprint is highly anomalous "
                "compared with the learned benign baseline."
            )
        }

    if score >= 50:
        return {
            "module": "Fingerprinting",
            "score": round(score, 2),
            "severity": "Medium",
            "reason": (
                "The traffic fingerprint differs substantially "
                "from the expected benign traffic profile."
            )
        }

    if score >= 25:
        return {
            "module": "Fingerprinting",
            "score": round(score, 2),
            "severity": "Low",
            "reason": (
                "The traffic fingerprint contains some deviations "
                "from the benign baseline."
            )
        }

    return None


def _explain_behavior(score):
    if score >= 75:
        return {
            "module": "Behavioral Analytics",
            "score": round(score, 2),
            "severity": "High",
            "reason": (
                "The recent traffic behavior shows strong "
                "escalation, burst activity, or persistence."
            )
        }

    if score >= 50:
        return {
            "module": "Behavioral Analytics",
            "score": round(score, 2),
            "severity": "Medium",
            "reason": (
                "The recent traffic behavior shows suspicious "
                "changes or sustained abnormal activity."
            )
        }

    if score >= 25:
        return {
            "module": "Behavioral Analytics",
            "score": round(score, 2),
            "severity": "Low",
            "reason": (
                "The traffic history contains some behavioral "
                "irregularities."
            )
        }

    return None


def _explain_prediction(score):
    if score >= 75:
        return {
            "module": "Predictive Threat Detection",
            "score": round(score, 2),
            "severity": "High",
            "reason": (
                "The temporal prediction model estimates a high "
                "probability of a near-future threat."
            )
        }

    if score >= 50:
        return {
            "module": "Predictive Threat Detection",
            "score": round(score, 2),
            "severity": "Medium",
            "reason": (
                "The temporal prediction model estimates an "
                "elevated probability of a near-future threat."
            )
        }

    if score >= 25:
        return {
            "module": "Predictive Threat Detection",
            "score": round(score, 2),
            "severity": "Low",
            "reason": (
                "The temporal prediction model detects some "
                "potential for future threat activity."
            )
        }

    return None


# ============================================================
# EXPLANATION BUILDER
# ============================================================

def _build_explanations(
    ddos_score,
    fingerprint_score,
    behavior_score,
    prediction_score
):
    explanations = []

    module_explainers = [
        _explain_ddos(ddos_score),
        _explain_fingerprint(fingerprint_score),
        _explain_behavior(behavior_score),
        _explain_prediction(prediction_score)
    ]

    for explanation in module_explainers:
        if explanation is not None:
            explanations.append(explanation)

    explanations.sort(
        key=lambda item: item["score"],
        reverse=True
    )

    return explanations


# ============================================================
# HUMAN-READABLE SUMMARY
# ============================================================

def _build_summary(unified_score, risk_level, explanations):
    if not explanations:
        return (
            f"The unified threat score is {unified_score:.2f}, "
            f"classified as {risk_level}. "
            "No major threat indicators were identified."
        )

    dominant = explanations[0]

    return (
        f"The unified threat score is {unified_score:.2f}, "
        f"classified as {risk_level}. "
        f"The strongest contributing indicator is "
        f"{dominant['module']} with a score of "
        f"{dominant['score']:.2f}. "
        f"{dominant['reason']}"
    )


# ============================================================
# MAIN XAI FUNCTION
# ============================================================

def explain_threat(data):
    if not isinstance(data, dict):
        raise ValueError("JSON object is required")

    required_fields = [
        "unified_threat_score",
        "risk_level",
        "ddos_score",
        "fingerprint_score",
        "behavior_score",
        "prediction_score"
    ]

    for field in required_fields:
        if field not in data:
            raise ValueError(f"{field} is required")

    unified_score = _safe_score(
        data["unified_threat_score"],
        "unified_threat_score"
    )

    ddos_score = _safe_score(
        data["ddos_score"],
        "ddos_score"
    )

    fingerprint_score = _safe_score(
        data["fingerprint_score"],
        "fingerprint_score"
    )

    behavior_score = _safe_score(
        data["behavior_score"],
        "behavior_score"
    )

    prediction_score = _safe_score(
        data["prediction_score"],
        "prediction_score"
    )

    risk_level = data["risk_level"]

    if not isinstance(risk_level, str) or not risk_level.strip():
        raise ValueError("risk_level must be a non-empty string")

    explanations = _build_explanations(
        ddos_score,
        fingerprint_score,
        behavior_score,
        prediction_score
    )

    dominant_module = (
        explanations[0]["module"]
        if explanations
        else "None"
    )

    summary = _build_summary(
        unified_score,
        risk_level,
        explanations
    )

    return {
        "unified_threat_score": round(unified_score, 2),
        "risk_level": risk_level,
        "dominant_risk_module": dominant_module,
        "summary": summary,
        "explanations": explanations,
        "explanation_count": len(explanations),
        "model": MODULE_NAME,
        "model_version": MODEL_VERSION
    }


# ============================================================
# HEALTH
# ============================================================

def explainable_ai_health():
    return {
        "module": MODULE_NAME,
        "status": "ready",
        "version": MODEL_VERSION,
        "explanation_type": "Model-agnostic rule-based interpretation",
        "upstream_modules": [
            "DDoS Detection",
            "Fingerprinting",
            "Behavioral Analytics",
            "Predictive Threat Detection",
            "Unified Threat Scoring"
        ]
    }