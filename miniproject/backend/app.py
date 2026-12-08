from flask import Flask, request, jsonify
from flask_cors import CORS

import joblib
import pandas as pd
import numpy as np
import os

from fingerprint_module import (
    calculate_fingerprint_score,
    fingerprint_health
)

from behavioral_module import (
    calculate_behavior,
    behavioral_health
)

from predictive_module import (
    predict_future_threat,
    predictive_health
)

from unified_scoring_module import (
    calculate_unified_score,
    unified_scoring_health
)

from explainable_ai_module import (
    explain_threat,
    explainable_ai_health
)

from automated_response_module import (
    determine_response,
    automated_response_health
)


# ============================================================
# INITIALIZE FLASK APP
# ============================================================

app = Flask(__name__)
CORS(app)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(
    BASE_DIR,
    "ddos_rf_model_5feature.pkl"
)


# ============================================================
# LOAD DDoS MODEL
# ============================================================

model = None
model_load_error = None

try:
    model = joblib.load(MODEL_PATH)
except Exception as error:
    model_load_error = str(error)


# ============================================================
# M1 — DDoS DETECTION
# ============================================================

DDoS_FEATURES = [
    "ACK Flag Count",
    "Init_Win_bytes_forward",
    "Inbound",
    "Flow Packets/s",
    "Destination Port"
]


# ============================================================
# M1 — MODEL PREDICTION NORMALIZER
# ============================================================

def _normalize_ddos_prediction(raw_prediction):
    """
    Convert the trained model's prediction into the API's
    numeric prediction + human-readable classification.

    Current model classes:
        BENIGN
        Syn

    API convention:
        0 = Benign
        1 = Attack
    """

    if isinstance(raw_prediction, str):
        label = raw_prediction.strip().lower()

        if label == "syn":
            return 1, "Attack"

        if label == "benign":
            return 0, "Benign"

        raise ValueError(
            f"Unsupported DDoS model class: {raw_prediction}"
        )

    if isinstance(raw_prediction, (bool, np.bool_)):
        numeric_prediction = int(raw_prediction)

    else:
        try:
            numeric_prediction = int(raw_prediction)
        except (TypeError, ValueError) as error:
            raise ValueError(
                f"Unsupported DDoS model prediction: {raw_prediction}"
            ) from error

    if numeric_prediction == 1:
        return 1, "Attack"

    if numeric_prediction == 0:
        return 0, "Benign"

    raise ValueError(
        f"Unsupported numeric DDoS model prediction: {numeric_prediction}"
    )


# ============================================================
# M1 — MODEL INFERENCE HELPER
# ============================================================

def _run_ddos_model(input_data):
    """
    Run the Random Forest model and return a consistent
    prediction structure regardless of whether the model
    returns string or numeric class labels.
    """

    if model is None:
        raise RuntimeError("DDoS model is not loaded")

    raw_prediction = model.predict(input_data)[0]

    prediction, classification = _normalize_ddos_prediction(
        raw_prediction
    )

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(input_data)[0]

        confidence = float(
            max(probabilities) * 100
        )

    else:

        confidence = 100.0

    return {
        "prediction": prediction,
        "classification": classification,
        "confidence": round(confidence, 2)
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "status": "ready" if model is not None else "degraded",
        "module": "DDoS Detection",
        "model_loaded": model is not None,
        "model": "Random Forest",
        "version": "5-feature",
        "features": DDoS_FEATURES,
        "error": model_load_error
    }), 200 if model is not None else 503


# ============================================================
# FEATURE GROUP HELPER
# ============================================================

def _feature_group_name(feature):

    groups = {

        "ACK Flag Count": "TCP Flags",

        "Init_Win_bytes_forward": "TCP Window",

        "Inbound": "Traffic Direction",

        "Flow Packets/s": "Flow Rate",

        "Destination Port": "Network Port"
    }

    return groups.get(feature, "Network Feature")


# ============================================================
# M1 — PREDICT FEATURES
# ============================================================

@app.route("/predict/features", methods=["GET", "POST"])
def predict_features():

    if request.method == "GET":

        return jsonify({
            "status": "success",
            "features": DDoS_FEATURES,
            "feature_count": len(DDoS_FEATURES)
        }), 200

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({
                "status": "error",
                "message": "JSON object is required"
            }), 400

        missing = [
            feature
            for feature in DDoS_FEATURES
            if feature not in data
        ]

        if missing:

            return jsonify({
                "status": "error",
                "message": "Missing required features",
                "missing_features": missing
            }), 400

        values = []

        for feature in DDoS_FEATURES:

            value = data[feature]

            if isinstance(value, bool):

                raise ValueError(
                    f"{feature} must be numeric"
                )

            try:

                numeric_value = float(value)

            except (TypeError, ValueError):

                raise ValueError(
                    f"{feature} must be numeric"
                )

            if not np.isfinite(numeric_value):

                raise ValueError(
                    f"{feature} must be a finite number"
                )

            values.append(numeric_value)

        input_data = pd.DataFrame(
            [values],
            columns=DDoS_FEATURES
        )

        result = _run_ddos_model(input_data)

        return jsonify({

            "status": "success",

            "module": "DDoS Detection",

            "prediction": result["prediction"],

            "classification": result["classification"],

            "confidence": result["confidence"],

            "features_used": DDoS_FEATURES

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# DEMO DATASET CONTEXT
# ============================================================

def _demo_dataset_context():

    dataset_path = os.path.join(
        BASE_DIR,
        "..",
        "dataset",
        "balanced_syn.csv"
    )

    dataset_path = os.path.abspath(dataset_path)

    if not os.path.exists(dataset_path):

        return None

    try:

        df = pd.read_csv(dataset_path)

        df.columns = df.columns.str.strip()

        return df

    except Exception:

        return None


# ============================================================
# EXTRACT M1 FEATURES FROM DATASET ROW
# ============================================================

def _feature_values_from_row(row):

    values = {}

    for feature in DDoS_FEATURES:

        value = row.get(feature)

        try:

            numeric_value = float(value)

            if not np.isfinite(numeric_value):
                return None

            values[feature] = numeric_value

        except (TypeError, ValueError):

            return None

    return values


# ============================================================
# FIND DEMO SAMPLES
# ============================================================

def _find_demo_samples(df, label_value, count=1):

    if df is None:
        return []

    if "Label" not in df.columns:
        return []

    matches = df[
        df["Label"]
        .astype(str)
        .str.strip()
        .str.lower()
        == label_value.lower()
    ]

    samples = []

    for _, row in matches.iterrows():

        values = _feature_values_from_row(row)

        if values is not None:

            samples.append(values)

        if len(samples) >= count:
            break

    return samples


# ============================================================
# M1 — DEMO SAMPLES
# ============================================================

@app.route("/predict/samples", methods=["GET"])
def predict_samples():

    df = _demo_dataset_context()

    if df is None:

        return jsonify({

            "status": "error",

            "message": "Demo dataset not found"

        }), 404

    benign_samples = _find_demo_samples(
        df,
        "BENIGN",
        3
    )

    attack_samples = _find_demo_samples(
        df,
        "Syn",
        3
    )

    return jsonify({

        "status": "success",

        "dataset": "balanced_syn.csv",

        "samples": {

            "benign": benign_samples,

            "attack": attack_samples

        }

    }), 200


# ============================================================
# M1 — PREDICT SINGLE DEMO SAMPLE
# ============================================================

@app.route("/predict/sample", methods=["POST"])
def predict_sample():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        sample_type = data.get(
            "sample",
            "benign"
        )

        df = _demo_dataset_context()

        if df is None:

            return jsonify({

                "status": "error",

                "message": "Demo dataset not found"

            }), 404

        if str(sample_type).lower() == "attack":

            samples = _find_demo_samples(
                df,
                "Syn",
                1
            )

        else:

            samples = _find_demo_samples(
                df,
                "BENIGN",
                1
            )

        if not samples:

            return jsonify({

                "status": "error",

                "message": "Suitable demo sample not found"

            }), 404

        sample = samples[0]

        input_data = pd.DataFrame(
            [sample],
            columns=DDoS_FEATURES
        )

        result = _run_ddos_model(input_data)

        return jsonify({

            "status": "success",

            "module": "DDoS Detection",

            "sample_type": sample_type,

            "prediction": result["prediction"],

            "classification": result["classification"],

            "confidence": result["confidence"],

            "features": sample

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M1 — GENERIC PREDICT ENDPOINT
# ============================================================

@app.route("/predict", methods=["POST"])
def predict():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        missing = [
            feature
            for feature in DDoS_FEATURES
            if feature not in data
        ]

        if missing:

            return jsonify({

                "status": "error",

                "message": "Missing required features",

                "missing_features": missing

            }), 400

        values = []

        for feature in DDoS_FEATURES:

            value = data[feature]

            if isinstance(value, bool):

                raise ValueError(
                    f"{feature} must be numeric"
                )

            try:

                numeric_value = float(value)

            except (TypeError, ValueError):

                raise ValueError(
                    f"{feature} must be numeric"
                )

            if not np.isfinite(numeric_value):

                raise ValueError(
                    f"{feature} must be a finite number"
                )

            values.append(numeric_value)

        input_data = pd.DataFrame(
            [values],
            columns=DDoS_FEATURES
        )

        result = _run_ddos_model(input_data)

        return jsonify({

            "status": "success",

            "module": "DDoS Detection",

            "results": [{

                "prediction": result["prediction"],

                "classification": result["classification"],

                "confidence": result["confidence"],

                "features": data

            }]

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M2 — DEVICE / TRAFFIC FINGERPRINTING
# ============================================================

@app.route("/fingerprint", methods=["POST"])
def fingerprint():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        result = calculate_fingerprint_score(data)

        return jsonify({

            "status": "success",

            "module": "Device/Traffic Fingerprinting",

            "results": [result]

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M2 HEALTH
# ============================================================

@app.route("/fingerprint/health", methods=["GET"])
def fingerprint_health_endpoint():

    try:

        result = fingerprint_health()

        return jsonify(result), 200

    except Exception as error:

        return jsonify({

            "module": "Device/Traffic Fingerprinting",

            "status": "degraded",

            "error": str(error)

        }), 503


# ============================================================
# M3 — BEHAVIORAL ANALYTICS
# ============================================================

@app.route("/behavior", methods=["POST"])
def behavior():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        result = calculate_behavior(data)

        return jsonify({

            "status": "success",

            "module": "Behavioral Analytics",

            "results": [result]

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M3 HEALTH
# ============================================================

@app.route("/behavior/health", methods=["GET"])
def behavioral_health_endpoint():

    try:

        result = behavioral_health()

        return jsonify(result), 200

    except Exception as error:

        return jsonify({

            "module": "Behavioral Analytics",

            "status": "degraded",

            "error": str(error)

        }), 503


# ============================================================
# M4 — PREDICTIVE THREAT DETECTION
# ============================================================

@app.route("/predictive", methods=["POST"])
def predictive():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        flow_history = data.get(
            "flow_history"
        )

        if isinstance(flow_history, list):

            print(
                f"[M4] Received "
                f"{len(flow_history)} flow observations"
            )

        result = predict_future_threat(data)

        return jsonify({

            "status": "success",

            "module": "Predictive Threat Detection",

            "results": [result]

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except RuntimeError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 503

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M4 HEALTH
# ============================================================

@app.route("/predictive/health", methods=["GET"])
def predictive_health_endpoint():

    try:

        result = predictive_health()

        status_code = (
            200
            if result.get("status") == "ready"
            else 503
        )

        return jsonify(result), status_code

    except Exception as error:

        return jsonify({

            "module": "Predictive Threat Detection",

            "status": "degraded",

            "error": str(error)

        }), 503


# ============================================================
# M5 — UNIFIED THREAT SCORING
# ============================================================

@app.route("/unified-score", methods=["POST"])
def unified_score():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        result = calculate_unified_score(data)

        return jsonify({

            "status": "success",

            "module": "Unified Threat Scoring",

            "results": [result]

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M5 HEALTH
# ============================================================

@app.route("/unified-score/health", methods=["GET"])
def unified_scoring_health_endpoint():

    try:

        result = unified_scoring_health()

        status_code = (
            200
            if result.get("status") == "ready"
            else 503
        )

        return jsonify(result), status_code

    except Exception as error:

        return jsonify({

            "module": "Unified Threat Scoring",

            "status": "degraded",

            "error": str(error)

        }), 503


# ============================================================
# M6 — EXPLAINABLE AI
# ============================================================

@app.route("/explain", methods=["POST"])
def explain():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "status": "error",

                "message": "JSON object is required"

            }), 400

        result = explain_threat(data)

        return jsonify({

            "status": "success",

            "module": "Explainable AI",

            "results": [result]

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# M6 HEALTH
# ============================================================

@app.route("/explain/health", methods=["GET"])
def explainable_ai_health_endpoint():

    try:

        result = explainable_ai_health()

        status_code = (
            200
            if result.get("status") == "ready"
            else 503
        )

        return jsonify(result), status_code

    except Exception as error:

        return jsonify({

            "module": "Explainable AI",

            "status": "degraded",

            "error": str(error)

        }), 503


# ============================================================
# M7 — AUTOMATED RESPONSE
# ============================================================

@app.route("/response", methods=["POST"])
def automated_response():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({
                "status": "error",
                "message": "JSON object is required"
            }), 400

        required_fields = [
            "unified_threat_score",
            "risk_level",
            "ddos_score",
            "fingerprint_score",
            "behavior_score",
            "prediction_score"
        ]

        missing = [
            field
            for field in required_fields
            if field not in data
        ]

        if missing:

            return jsonify({
                "status": "error",
                "message": "Missing required fields",
                "missing_fields": missing
            }), 400

        result = determine_response(
            unified_threat_score=data["unified_threat_score"],
            risk_level=data["risk_level"],
            ddos_score=data["ddos_score"],
            fingerprint_score=data["fingerprint_score"],
            behavior_score=data["behavior_score"],
            prediction_score=data["prediction_score"],
            dominant_module=data.get(
                "dominant_module",
                ""
            ),
            explanation_summary=data.get(
                "explanation_summary",
                ""
            )
        )

        return jsonify(result), 200

    except ValueError as error:

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400

    except Exception as error:

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ============================================================
# M7 HEALTH
# ============================================================

@app.route("/response/health", methods=["GET"])
def automated_response_health_endpoint():

    try:

        result = automated_response_health()

        status_code = (
            200
            if result.get("status") == "ready"
            else 503
        )

        return jsonify(result), status_code

    except Exception as error:

        return jsonify({
            "module": "Automated Response",
            "status": "degraded",
            "error": str(error)
        }), 503


# ============================================================
# METRICS
# ============================================================

@app.route("/metrics", methods=["GET"])
def metrics():

    df = _demo_dataset_context()

    if df is None:

        return jsonify({

            "status": "error",

            "message": "Dataset not found"

        }), 404

    try:

        total_transactions = len(df)

        if "Label" in df.columns:

            labels = (
                df["Label"]
                .astype(str)
                .str.strip()
            )

            benign_count = int(
                (labels.str.upper() == "BENIGN")
                .sum()
            )

            attack_count = int(
                (labels.str.lower() == "syn")
                .sum()
            )

        else:

            benign_count = 0
            attack_count = 0

        return jsonify({

            "status": "success",

            "total_flows": total_transactions,

            "benign_flows": benign_count,

            "attack_flows": attack_count,

            "attack_rate": round(
                (
                    attack_count /
                    total_transactions *
                    100
                )
                if total_transactions > 0
                else 0,
                2
            )

        }), 200

    except Exception as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 500


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("SENTINEL AI — CYBERSECURITY THREAT DETECTION BACKEND")
    print("=" * 70)

    print(
        "M1 DDoS Model:",
        "READY" if model is not None else "DEGRADED"
    )

    try:

        m2 = fingerprint_health()

        print(
            "M2 Fingerprinting:",
            m2.get("status", "unknown").upper()
        )

    except Exception:

        print(
            "M2 Fingerprinting: DEGRADED"
        )

    try:

        m3 = behavioral_health()

        print(
            "M3 Behavioral Analytics:",
            m3.get("status", "unknown").upper()
        )

    except Exception:

        print(
            "M3 Behavioral Analytics: DEGRADED"
        )

    try:

        m4 = predictive_health()

        print(
            "M4 Predictive Threat Detection:",
            m4.get("status", "unknown").upper()
        )

    except Exception:

        print(
            "M4 Predictive Threat Detection: DEGRADED"
        )

    try:

        m5 = unified_scoring_health()

        print(
            "M5 Unified Threat Scoring:",
            m5.get("status", "unknown").upper()
        )

    except Exception:

        print(
            "M5 Unified Threat Scoring: DEGRADED"
        )

    try:

        m6 = explainable_ai_health()

        print(
            "M6 Explainable AI:",
            m6.get("status", "unknown").upper()
        )

    except Exception:

        print(
            "M6 Explainable AI: DEGRADED"
        )

    try:

        m7 = automated_response_health()

        print(
            "M7 Automated Response:",
            m7.get("status", "unknown").upper()
        )

    except Exception:

        print(
            "M7 Automated Response: DEGRADED"
        )

    print("=" * 70)
    print("Server: http://127.0.0.1:5000")
    print("=" * 70)

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )