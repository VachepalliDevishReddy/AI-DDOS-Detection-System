import math
import statistics


BEHAVIOR_THRESHOLD = 50.0
HIGH_RISK_THRESHOLD = 75.0


def _safe_float(value):
    if isinstance(value, bool):
        raise ValueError(
            "All behavioral values must be numeric"
        )

    if value is None or (
        isinstance(value, str)
        and not value.strip()
    ):
        raise ValueError(
            "Flow packet history entries cannot be empty"
        )

    try:
        numeric_value = float(value)
    except (TypeError, ValueError) as e:
        raise ValueError(
            "All behavioral values must be numeric"
        ) from e

    if not math.isfinite(numeric_value):
        raise ValueError(
            "All behavioral values must be finite numbers"
        )

    return numeric_value


def _calculate_trend(values):
    if len(values) < 2:
        return "Stable"

    first = values[0]
    last = values[-1]

    if first == 0:
        if last > 0:
            return "Increasing"
        return "Stable"

    change_percent = (
        (last - first) / abs(first)
    ) * 100

    if change_percent >= 20:
        return "Increasing"

    if change_percent <= -20:
        return "Decreasing"

    return "Stable"


def _calculate_burst(values):
    if len(values) < 3:
        return False

    baseline = statistics.median(values[:-1])

    if baseline <= 0:
        return values[-1] > 1000

    return values[-1] >= baseline * 3


def _calculate_persistence(values):
    if not values:
        return 0.0

    abnormal_count = sum(
        1
        for value in values
        if value >= 1000
    )

    return round(
        (abnormal_count / len(values)) * 100,
        2
    )


def _calculate_escalation(values):
    if len(values) < 3:
        return 0.0

    changes = []

    for i in range(1, len(values)):
        previous = values[i - 1]
        current = values[i]

        if previous > 0:
            change = (
                (current - previous) / previous
            ) * 100

            changes.append(change)

    if not changes:
        return 0.0

    positive_changes = [
        change
        for change in changes
        if change > 0
    ]

    if not positive_changes:
        return 0.0

    return round(
        min(
            statistics.mean(positive_changes),
            100
        ),
        2
    )


def calculate_behavior(data):

    if not isinstance(data, dict):
        raise ValueError(
            "JSON object is required"
        )

    if "flow_packets_history" not in data:
        raise ValueError(
            "flow_packets_history is required"
        )

    history = data["flow_packets_history"]

    if not isinstance(history, list):
        raise ValueError(
            "flow_packets_history must be a list"
        )

    if len(history) < 2:
        raise ValueError(
            "At least two observations are required"
        )

    values = [
        _safe_float(value)
        for value in history
    ]

    if any(value < 0 for value in values):
        raise ValueError(
            "Flow packet rates cannot be negative"
        )

    trend = _calculate_trend(values)
    burst_detected = _calculate_burst(values)
    persistence = _calculate_persistence(values)
    escalation = _calculate_escalation(values)

    maximum_rate = max(values)
    average_rate = statistics.mean(values)

    score = 0.0

    if trend == "Increasing":
        score += 25

    if burst_detected:
        score += 25

    score += persistence * 0.25
    score += escalation * 0.25

    if maximum_rate >= 10000:
        score += 25

    score = round(
        max(
            0.0,
            min(
                100.0,
                score
            )
        ),
        2
    )

    if score >= HIGH_RISK_THRESHOLD:
        classification = "High Risk"

    elif score >= BEHAVIOR_THRESHOLD:
        classification = "Suspicious"

    else:
        classification = "Normal"

    return {
        "behavior_score": score,
        "classification": classification,
        "trend": trend,
        "burst_detected": burst_detected,
        "persistence": persistence,
        "escalation": escalation,
        "average_flow_packets": round(
            average_rate,
            2
        ),
        "maximum_flow_packets": round(
            maximum_rate,
            2
        ),
        "observations": len(values)
    }


def behavioral_health():

    return {
        "module": "Behavioral Analytics",
        "status": "ready",
        "version": "v1",
        "threshold": BEHAVIOR_THRESHOLD,
        "high_risk_threshold": HIGH_RISK_THRESHOLD
    }