import math


# ============================================================
# M5 — UNIFIED THREAT SCORING
# ============================================================

MODULE_NAME = "Unified Threat Scoring"
MODEL_VERSION = "v1"


# ------------------------------------------------------------
# Module weights
# ------------------------------------------------------------
#
# M1: Direct DDoS detection
# M2: Traffic/device fingerprint anomaly
# M3: Behavioral escalation
# M4: Future threat prediction
#
# The weights sum to 1.0.
# ------------------------------------------------------------

WEIGHTS = {
    "ddos": 0.35,
    "fingerprint": 0.20,
    "behavior": 0.25,
    "prediction": 0.20
}


# ------------------------------------------------------------
# Risk thresholds
# ------------------------------------------------------------

RISK_THRESHOLDS = {
    "Low": 25.0,
    "Medium": 50.0,
    "High": 75.0,
    "Critical": 90.0
}


# ============================================================
# VALIDATION HELPERS
# ============================================================

def _safe_score(value, field_name):
    """
    Validate and normalize a score to the range 0–100.
    """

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
        raise ValueError(f"{field_name} must be between 0 and 100")

    return numeric_value


def _validate_weights():
    """
    Ensure configured weights are valid.
    """

    if not WEIGHTS:
        raise ValueError("Scoring weights cannot be empty")

    total = sum(WEIGHTS.values())

    if not math.isfinite(total):
        raise ValueError("Scoring weight total must be finite")

    if abs(total - 1.0) > 0.000001:
        raise ValueError("Scoring weights must sum to 1.0")


# ============================================================
# RISK CLASSIFICATION
# ============================================================

def _classify_risk(score):
    """
    Convert unified threat score into a risk level.
    """

    if score >= RISK_THRESHOLDS["Critical"]:
        return "Critical"

    if score >= RISK_THRESHOLDS["High"]:
        return "High"

    if score >= RISK_THRESHOLDS["Medium"]:
        return "Medium"

    return "Low"


# ============================================================
# RISK FACTOR GENERATION
# ============================================================

def _build_risk_factors(
    ddos_score,
    fingerprint_score,
    behavior_score,
    prediction_score
):
    """
    Generate human-readable factors from module scores.
    """

    factors = []

    # M1
    if ddos_score >= 75:
        factors.append("Strong DDoS attack evidence")
    elif ddos_score >= 50:
        factors.append("Elevated DDoS detection score")

    # M2
    if fingerprint_score >= 75:
        factors.append("Highly anomalous traffic fingerprint")
    elif fingerprint_score >= 50:
        factors.append("Abnormal traffic fingerprint")

    # M3
    if behavior_score >= 75:
        factors.append("Strong behavioral escalation")
    elif behavior_score >= 50:
        factors.append("Suspicious traffic behavior")

    # M4
    if prediction_score >= 75:
        factors.append("High predicted future threat")
    elif prediction_score >= 50:
        factors.append("Elevated future threat probability")

    if not factors:
        factors.append("No major threat indicators detected")

    return factors


# ============================================================
# MAIN UNIFIED SCORING FUNCTION
# ============================================================

def calculate_unified_score(data):
    """
    Calculate the unified threat score from M1–M4.

    Expected input:

    {
        "ddos_score": 0-100,
        "fingerprint_score": 0-100,
        "behavior_score": 0-100,
        "prediction_score": 0-100
    }
    """

    if not isinstance(data, dict):
        raise ValueError("JSON object is required")

    required_fields = [
        "ddos_score",
        "fingerprint_score",
        "behavior_score",
        "prediction_score"
    ]

    for field in required_fields:
        if field not in data:
            raise ValueError(f"{field} is required")

    _validate_weights()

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

    # --------------------------------------------------------
    # Weighted unified score
    # --------------------------------------------------------

    weighted_score = (
        ddos_score * WEIGHTS["ddos"]
        + fingerprint_score * WEIGHTS["fingerprint"]
        + behavior_score * WEIGHTS["behavior"]
        + prediction_score * WEIGHTS["prediction"]
    )

    unified_score = round(
        max(0.0, min(100.0, weighted_score)),
        2
    )

    risk_level = _classify_risk(unified_score)

    # --------------------------------------------------------
    # Individual weighted contributions
    # --------------------------------------------------------

    contributions = {
        "ddos": round(
            ddos_score * WEIGHTS["ddos"],
            2
        ),
        "fingerprint": round(
            fingerprint_score * WEIGHTS["fingerprint"],
            2
        ),
        "behavior": round(
            behavior_score * WEIGHTS["behavior"],
            2
        ),
        "prediction": round(
            prediction_score * WEIGHTS["prediction"],
            2
        )
    }

    risk_factors = _build_risk_factors(
        ddos_score,
        fingerprint_score,
        behavior_score,
        prediction_score
    )

    # --------------------------------------------------------
    # Dominant module
    # --------------------------------------------------------

    module_scores = {
        "DDoS Detection": ddos_score,
        "Fingerprinting": fingerprint_score,
        "Behavioral Analytics": behavior_score,
        "Predictive Threat Detection": prediction_score
    }

    dominant_module = max(
        module_scores,
        key=module_scores.get
    )

    return {
        "unified_threat_score": unified_score,
        "risk_level": risk_level,

        "module_scores": {
            "ddos": round(ddos_score, 2),
            "fingerprint": round(fingerprint_score, 2),
            "behavior": round(behavior_score, 2),
            "prediction": round(prediction_score, 2)
        },

        "module_weights": WEIGHTS.copy(),

        "weighted_contributions": contributions,

        "dominant_risk_module": dominant_module,

        "risk_factors": risk_factors,

        "model": MODULE_NAME,
        "model_version": MODEL_VERSION
    }


# ============================================================
# MODULE HEALTH
# ============================================================

def unified_scoring_health():
    """
    Return M5 module health/configuration information.
    """

    try:
        _validate_weights()
        status = "ready"
        error = None
    except Exception as exc:
        status = "degraded"
        error = str(exc)

    return {
        "module": MODULE_NAME,
        "status": status,
        "version": MODEL_VERSION,
        "weights": WEIGHTS.copy(),
        "risk_thresholds": RISK_THRESHOLDS.copy(),
        "error": error
    }