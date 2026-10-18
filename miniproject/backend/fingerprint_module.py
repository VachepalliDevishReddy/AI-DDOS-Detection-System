import math


SELECTED_FP_FEATURES = [
    "ACK Flag Count",
    "Flow Duration",
    "Total Length of Fwd Packets",
    "Fwd Packet Length Mean",
    "Flow Packets/s",
    "Destination Port",
    "Init_Win_bytes_forward"
]


FEATURE_WEIGHTS = {
    "ACK Flag Count": 2.5,
    "Flow Duration": 2.0,
    "Total Length of Fwd Packets": 2.0,
    "Fwd Packet Length Mean": 2.0,
    "Flow Packets/s": 2.0,
    "Destination Port": 1.5,
    "Init_Win_bytes_forward": 1.0
}


BASELINE = {
    "ACK Flag Count": {
        "median": 0.0,
        "q25": 0.0,
        "q75": 0.0,
        "iqr": 1.0
    },

    "Flow Duration": {
        "median": 20902.5,
        "q25": 6486.5,
        "q75": 101267.75,
        "iqr": 94781.25
    },

    "Total Length of Fwd Packets": {
        "median": 74.0,
        "q25": 0.0,
        "q75": 118.0,
        "iqr": 118.0
    },

    "Fwd Packet Length Mean": {
        "median": 32.0,
        "q25": 0.0,
        "q75": 44.0,
        "iqr": 44.0
    },

    "Flow Packets/s": {
        "median": 191.566,
        "q25": 58.177,
        "q75": 1766.885,
        "iqr": 1708.708
    },

    "Destination Port": {
        "median": 80.0,
        "q25": 53.0,
        "q75": 443.0,
        "iqr": 390.0
    },

    "Init_Win_bytes_forward": {
        "median": 246.0,
        "q25": -1.0,
        "q75": 1959.0,
        "iqr": 1960.0
    }
}


FINGERPRINT_THRESHOLD = 38.0


def _quantile_deviation(value, stats):
    q25 = stats["q25"]
    q75 = stats["q75"]
    iqr = max(stats["iqr"], 1e-9)

    if q25 <= value <= q75:
        return 0.0

    if value < q25:
        return (q25 - value) / iqr

    return (value - q75) / iqr


def _severity_amplification(deviation):
    if deviation <= 0:
        return 0.0

    if deviation <= 1:
        return deviation

    if deviation <= 2:
        return 1.0 + (deviation - 1.0) * 1.5

    return 2.5 + (deviation - 2.0) * 2.5


def _validated_feature_values(data):
    if not isinstance(data, dict):
        raise ValueError("JSON object is required")

    missing = [
        feature
        for feature in SELECTED_FP_FEATURES
        if feature not in data
    ]
    if missing:
        raise ValueError(
            "Missing fingerprint features: " + ", ".join(missing)
        )

    values = {}
    for feature in SELECTED_FP_FEATURES:
        value = data[feature]
        if isinstance(value, bool):
            raise ValueError(
                f"Fingerprint feature '{feature}' must be numeric"
            )
        if value is None or (
            isinstance(value, str)
            and not value.strip()
        ):
            raise ValueError(
                f"Fingerprint feature '{feature}' must have a value"
            )

        try:
            numeric_value = float(value)
        except (TypeError, ValueError) as e:
            raise ValueError(
                f"Fingerprint feature '{feature}' must be numeric"
            ) from e

        if not math.isfinite(numeric_value):
            raise ValueError(
                f"Fingerprint feature '{feature}' must be finite"
            )

        values[feature] = numeric_value

    return values


def calculate_feature_deviations(data):

    data = _validated_feature_values(data)
    deviations = {}

    # --------------------------------------------------------
    # ACK Flag Count
    # --------------------------------------------------------

    ack = float(data["ACK Flag Count"])

    deviations["ACK Flag Count"] = (
        0.0
        if ack == 0.0
        else 1.0
    )


    # --------------------------------------------------------
    # Flow Duration
    # --------------------------------------------------------

    deviations["Flow Duration"] = _quantile_deviation(
        float(data["Flow Duration"]),
        BASELINE["Flow Duration"]
    )


    # --------------------------------------------------------
    # Total Length of Forward Packets
    # --------------------------------------------------------

    deviations["Total Length of Fwd Packets"] = _quantile_deviation(
        float(data["Total Length of Fwd Packets"]),
        BASELINE["Total Length of Fwd Packets"]
    )


    # --------------------------------------------------------
    # Forward Packet Length Mean
    # --------------------------------------------------------

    deviations["Fwd Packet Length Mean"] = _quantile_deviation(
        float(data["Fwd Packet Length Mean"]),
        BASELINE["Fwd Packet Length Mean"]
    )


    # --------------------------------------------------------
    # Flow Packets/s
    #
    # Uses direct quantile deviation instead of log compression.
    # Extreme traffic rates therefore receive stronger anomaly
    # scores while remaining data-driven.
    # --------------------------------------------------------

    flow_packets = max(
        float(data["Flow Packets/s"]),
        0.0
    )

    flow_stats = BASELINE["Flow Packets/s"]

    raw_flow_deviation = _quantile_deviation(
        flow_packets,
        flow_stats
    )

    if raw_flow_deviation <= 0:

        deviations["Flow Packets/s"] = 0.0

    else:

        relative_excess = (
            flow_packets /
            max(flow_stats["q75"], 1e-9)
        )

        tail_amplification = (
            1.0 +
            math.log1p(relative_excess)
        )

        deviations["Flow Packets/s"] = (
            raw_flow_deviation *
            tail_amplification
        )


    # --------------------------------------------------------
    # Destination Port
    # --------------------------------------------------------

    destination_port = float(
        data["Destination Port"]
    )

    port_stats = BASELINE["Destination Port"]

    deviations["Destination Port"] = (
        0.0
        if (
            port_stats["q25"]
            <= destination_port
            <= port_stats["q75"]
        )
        else 1.0
    )


    # --------------------------------------------------------
    # Initial Forward Window Size
    # --------------------------------------------------------

    deviations["Init_Win_bytes_forward"] = _quantile_deviation(
        float(data["Init_Win_bytes_forward"]),
        BASELINE["Init_Win_bytes_forward"]
    )


    return deviations


def calculate_fingerprint_score(data):
    # --------------------------------------------------------
    # Calculate raw deviations
    # --------------------------------------------------------

    raw_deviations = calculate_feature_deviations(
        data
    )


    # --------------------------------------------------------
    # Amplify severe deviations
    # --------------------------------------------------------

    amplified_deviations = {
        feature: _severity_amplification(
            deviation
        )
        for feature, deviation
        in raw_deviations.items()
    }


    # --------------------------------------------------------
    # Weighted anomaly calculation
    # --------------------------------------------------------

    weighted_sum = sum(
        amplified_deviations[feature]
        * FEATURE_WEIGHTS[feature]

        for feature
        in SELECTED_FP_FEATURES
    )

    total_weight = sum(
        FEATURE_WEIGHTS.values()
    )

    average_deviation = (
        weighted_sum /
        total_weight
    )


    # --------------------------------------------------------
    # Convert deviation to 0-100 anomaly score
    # --------------------------------------------------------

    anomaly_score = 100.0 * (
        1.0 -
        math.exp(
            -0.8 *
            average_deviation
        )
    )


    anomaly_score = round(
        max(
            0.0,
            min(
                100.0,
                anomaly_score
            )
        ),
        2
    )


    # --------------------------------------------------------
    # Classification
    # --------------------------------------------------------

    classification = (
        "Anomalous"

        if anomaly_score >= FINGERPRINT_THRESHOLD

        else "Normal"
    )


    # --------------------------------------------------------
    # Return complete result
    # --------------------------------------------------------

    return {

        "anomaly_score":
            anomaly_score,

        "threshold":
            FINGERPRINT_THRESHOLD,

        "classification":
            classification,

        "feature_deviations": {

            key: round(
                value,
                4
            )

            for key, value
            in raw_deviations.items()
        },

        "severity_adjusted_deviations": {

            key: round(
                value,
                4
            )

            for key, value
            in amplified_deviations.items()
        }
    }


def fingerprint_health():

    return {

        "module":
            "Device/Traffic Fingerprinting",

        "status":
            "ready",

        "version":
            "v2",

        "threshold":
            FINGERPRINT_THRESHOLD,

        "features":
            SELECTED_FP_FEATURES
    }