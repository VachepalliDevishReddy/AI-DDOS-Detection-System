import os
import math
import joblib
import torch
import torch.nn as nn


BASE_DIR = os.path.dirname(__file__)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "predictive_threat_gru.pt"
)

SCALER_PATH = os.path.join(
    BASE_DIR,
    "predictive_threat_scaler.pkl"
)


SEQUENCE_LENGTH = 10
PREDICTION_HORIZON = 3


FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "ACK Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Inbound",
    "Destination Port"
]


MODEL_VERSION = "GRU-v1"
PREDICTION_THRESHOLD = 0.5


class PredictiveGRU(nn.Module):
    def __init__(
        self,
        input_size,
        hidden_size,
        num_layers,
        dropout
    ):
        super().__init__()

        effective_dropout = (
            dropout if num_layers > 1 else 0.0
        )

        self.gru = nn.GRU(
            input_size=input_size,
            hidden_size=hidden_size,
            num_layers=num_layers,
            batch_first=True,
            dropout=effective_dropout
        )

        self.classifier = nn.Linear(
            hidden_size,
            1
        )

    def forward(self, x):
        output, _ = self.gru(x)

        last_output = output[:, -1, :]

        logits = self.classifier(
            last_output
        )

        return logits.squeeze(1)


_model = None
_scaler = None
_load_error = None


def _load_artifacts():
    global _model
    global _scaler
    global _load_error

    try:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                f"Predictive model not found: {MODEL_PATH}"
            )

        if not os.path.exists(SCALER_PATH):
            raise FileNotFoundError(
                f"Predictive scaler not found: {SCALER_PATH}"
            )

        checkpoint = torch.load(
            MODEL_PATH,
            map_location="cpu"
        )

        input_size = checkpoint.get(
            "input_size",
            len(FEATURES)
        )

        hidden_size = checkpoint.get(
            "hidden_size",
            32
        )

        num_layers = checkpoint.get(
            "num_layers",
            1
        )

        dropout = checkpoint.get(
            "dropout",
            0.0
        )

        _model = PredictiveGRU(
            input_size=input_size,
            hidden_size=hidden_size,
            num_layers=num_layers,
            dropout=dropout
        )

        _model.load_state_dict(
            checkpoint["model_state_dict"]
        )

        _model.eval()

        _scaler = joblib.load(
            SCALER_PATH
        )

        _load_error = None

    except Exception as error:
        _model = None
        _scaler = None
        _load_error = str(error)


_load_artifacts()


def _safe_numeric_value(value, feature_name):
    if isinstance(value, bool):
        raise ValueError(
            f"{feature_name} must be numeric"
        )

    if value is None:
        raise ValueError(
            f"{feature_name} cannot be null"
        )

    try:
        numeric_value = float(value)
    except (TypeError, ValueError) as error:
        raise ValueError(
            f"{feature_name} must be numeric"
        ) from error

    if not math.isfinite(numeric_value):
        raise ValueError(
            f"{feature_name} must be a finite number"
        )

    return numeric_value


def _validate_history(flow_history):
    if not isinstance(flow_history, list):
        raise ValueError(
            "flow_history must be a list"
        )

    if len(flow_history) < SEQUENCE_LENGTH:
        raise ValueError(
            f"At least {SEQUENCE_LENGTH} flow observations are required"
        )

    validated_history = []

    for index, flow in enumerate(flow_history):

        if not isinstance(flow, dict):
            raise ValueError(
                f"Flow observation {index + 1} must be a JSON object"
            )

        validated_flow = {}

        for feature in FEATURES:

            if feature not in flow:
                raise ValueError(
                    f"Flow observation {index + 1} "
                    f"is missing feature: {feature}"
                )

            validated_flow[feature] = _safe_numeric_value(
                flow[feature],
                feature
            )

        validated_history.append(
            validated_flow
        )

    return validated_history


def predict_future_threat(data):
    if not isinstance(data, dict):
        raise ValueError(
            "JSON object is required"
        )

    if "flow_history" not in data:
        raise ValueError(
            "flow_history is required"
        )

    flow_history = _validate_history(
        data["flow_history"]
    )

    if _model is None:
        raise RuntimeError(
            f"Predictive model is unavailable: {_load_error}"
        )

    if _scaler is None:
        raise RuntimeError(
            f"Predictive scaler is unavailable: {_load_error}"
        )

    recent_flows = flow_history[
        -SEQUENCE_LENGTH:
    ]

    feature_matrix = []

    for flow in recent_flows:
        feature_matrix.append(
            [
                flow[feature]
                for feature in FEATURES
            ]
        )

    scaled_features = _scaler.transform(
        feature_matrix
    )

    input_tensor = torch.tensor(
        scaled_features,
        dtype=torch.float32
    ).unsqueeze(0)

    with torch.no_grad():

        logits = _model(
            input_tensor
        )

        probability = torch.sigmoid(
            logits
        ).item()

    prediction = (
        1
        if probability >= PREDICTION_THRESHOLD
        else 0
    )

    if prediction == 1:
        classification = "Future Threat Likely"
    else:
        classification = "Future Threat Unlikely"

    return {
        "prediction": prediction,
        "classification": classification,
        "future_threat_probability": round(
            probability * 100,
            2
        ),
        "prediction_threshold": PREDICTION_THRESHOLD,
        "prediction_horizon_flows": PREDICTION_HORIZON,
        "sequence_length": SEQUENCE_LENGTH,
        "flows_received": len(flow_history),
        "features_used": FEATURES,
        "model": "GRU",
        "model_version": MODEL_VERSION
    }


def predictive_health():
    return {
        "module": "Predictive Threat Detection",
        "status": (
            "ready"
            if _model is not None and _scaler is not None
            else "degraded"
        ),
        "version": MODEL_VERSION,
        "model": "GRU",
        "model_loaded": _model is not None,
        "scaler_loaded": _scaler is not None,
        "sequence_length": SEQUENCE_LENGTH,
        "prediction_horizon": PREDICTION_HORIZON,
        "feature_count": len(FEATURES),
        "feature_names": FEATURES,
        "threshold": PREDICTION_THRESHOLD,
        "error": _load_error
    }