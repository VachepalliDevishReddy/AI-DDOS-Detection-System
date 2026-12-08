"""
M4 - Predictive Threat Detection

Task:
    Given the previous 10 traffic flows, predict whether
    a threat will occur within the NEXT 3 flows.

Target:
    1 = at least one of the next 3 flows is SYN/attack
    0 = all next 3 flows are BENIGN

This is intentionally evaluated against a persistence baseline.
"""

from pathlib import Path
import json
import random

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
)

from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, TensorDataset


# ============================================================
# Paths
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_PATH = (
    PROJECT_ROOT
    / "miniproject"
    / "dataset"
    / "balanced_syn.csv"
)

BACKEND_DIR = (
    PROJECT_ROOT
    / "miniproject"
    / "backend"
)

MODEL_PATH = (
    BACKEND_DIR
    / "predictive_threat_gru.pt"
)

SCALER_PATH = (
    BACKEND_DIR
    / "predictive_threat_scaler.pkl"
)

METRICS_PATH = (
    BACKEND_DIR
    / "predictive_threat_metrics.json"
)


# ============================================================
# Configuration
# ============================================================

SEQUENCE_LENGTH = 10
PREDICTION_HORIZON = 3

TRAIN_RATIO = 0.70
VALIDATION_RATIO = 0.15

RANDOM_SEED = 42

BATCH_SIZE = 32

HIDDEN_SIZE = 32
NUM_LAYERS = 1
DROPOUT = 0.0

LEARNING_RATE = 0.001
WEIGHT_DECAY = 0.0001

MAX_EPOCHS = 100
PATIENCE = 12


# ============================================================
# Features
# ============================================================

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
    "Destination Port",
]


# ============================================================
# Reproducibility
# ============================================================

def set_seed(seed=RANDOM_SEED):

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


# ============================================================
# GRU Model
# ============================================================

class PredictiveGRU(nn.Module):

    def __init__(
        self,
        input_size,
        hidden_size=HIDDEN_SIZE,
        num_layers=NUM_LAYERS,
        dropout=DROPOUT,
    ):

        super().__init__()

        effective_dropout = (
            dropout
            if num_layers > 1
            else 0.0
        )

        self.gru = nn.GRU(
            input_size=input_size,
            hidden_size=hidden_size,
            num_layers=num_layers,
            batch_first=True,
            dropout=effective_dropout,
        )

        self.classifier = nn.Linear(
            hidden_size,
            1,
        )

    def forward(self, x):

        output, _ = self.gru(x)

        last_output = output[:, -1, :]

        logits = self.classifier(
            last_output
        )

        return logits.squeeze(1)


# ============================================================
# Dataset loading
# ============================================================

def load_dataset():

    print("=" * 70)
    print("M4 PREDICTIVE THREAT DETECTION")
    print("=" * 70)

    print(
        f"\nPrediction horizon: "
        f"next {PREDICTION_HORIZON} flows"
    )

    df = pd.read_csv(
        DATASET_PATH
    )

    # Normalize CSV column names in memory.
    df.columns = (
        df.columns
        .str.strip()
    )

    required = [
        "Timestamp",
        "Label",
        *FEATURES,
    ]

    missing = [
        column
        for column in required
        if column not in df.columns
    ]

    if missing:

        raise ValueError(
            f"Missing columns: {missing}"
        )

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"],
        errors="coerce",
    )

    if df["Timestamp"].isna().any():

        raise ValueError(
            "Invalid timestamps detected."
        )

    df = (
        df
        .sort_values("Timestamp")
        .reset_index(drop=True)
    )

    for feature in FEATURES:

        df[feature] = pd.to_numeric(
            df[feature],
            errors="coerce",
        )

    label_map = {
        "BENIGN": 0,
        "Syn": 1,
    }

    df["current_label"] = (
        df["Label"]
        .map(label_map)
    )

    if df["current_label"].isna().any():

        unknown = (
            df.loc[
                df["current_label"].isna(),
                "Label",
            ]
            .unique()
        )

        raise ValueError(
            f"Unknown labels: {unknown}"
        )

    df[FEATURES] = (
        df[FEATURES]
        .replace(
            [np.inf, -np.inf],
            np.nan,
        )
    )

    print("\nDataset summary:")

    print(
        f"Rows: {len(df)}"
    )

    print(
        f"BENIGN: "
        f"{(df['current_label'] == 0).sum()}"
    )

    print(
        f"Syn: "
        f"{(df['current_label'] == 1).sum()}"
    )

    print(
        f"Time: "
        f"{df['Timestamp'].min()} "
        f"-> "
        f"{df['Timestamp'].max()}"
    )

    return df


# ============================================================
# Temporal split
# ============================================================

def temporal_split(df):

    n = len(df)

    train_end = int(
        n * TRAIN_RATIO
    )

    validation_end = int(
        n
        * (
            TRAIN_RATIO
            + VALIDATION_RATIO
        )
    )

    train = df.iloc[
        :train_end
    ].copy()

    validation = df.iloc[
        train_end:validation_end
    ].copy()

    test = df.iloc[
        validation_end:
    ].copy()

    print("\nTemporal split:")

    for name, part in [
        ("Train", train),
        ("Validation", validation),
        ("Test", test),
    ]:

        print(
            f"{name}: "
            f"{len(part)} rows | "
            f"BENIGN="
            f"{(part['current_label'] == 0).sum()} | "
            f"Syn="
            f"{(part['current_label'] == 1).sum()}"
        )

    return train, validation, test


# ============================================================
# Split-specific cleaning
# ============================================================

def clean_features(df):

    values = (
        df[FEATURES]
        .copy()
    )

    values = (
        values
        .replace(
            [np.inf, -np.inf],
            np.nan,
        )
        .ffill()
        .bfill()
    )

    for column in FEATURES:

        if values[column].isna().any():

            median = (
                values[column]
                .median()
            )

            if pd.isna(median):

                median = 0.0

            values[column] = (
                values[column]
                .fillna(median)
            )

    array = values.to_numpy(
        dtype=np.float64
    )

    if not np.isfinite(array).all():

        raise ValueError(
            "Non-finite values remain."
        )

    return array


# ============================================================
# Build predictive targets
# ============================================================

def make_future_target(
    labels,
    horizon=PREDICTION_HORIZON,
):

    """
    For each current position i:

        target = 1 if ANY of:
            label[i+1]
            label[i+2]
            label[i+3]

        is an attack.

    The final 'horizon' positions cannot be used because
    their future labels do not exist.
    """

    labels = np.asarray(
        labels,
        dtype=np.int64,
    )

    targets = []

    valid_positions = (
        len(labels) - horizon
    )

    for index in range(
        valid_positions
    ):

        future_window = labels[
            index + 1:
            index + 1 + horizon
        ]

        targets.append(
            int(
                np.any(
                    future_window == 1
                )
            )
        )

    return np.asarray(
        targets,
        dtype=np.float32,
    )


# ============================================================
# Sequence creation
# ============================================================

def make_sequences(
    features,
    labels,
):

    targets = make_future_target(
        labels
    )

    X = []
    y = []

    # A target exists for positions
    # 0 ... len(labels)-horizon-1.
    #
    # The sequence ending at index i predicts
    # whether any threat occurs in i+1 ... i+horizon.

    max_index = (
        len(targets)
    )

    for index in range(
        SEQUENCE_LENGTH,
        max_index,
    ):

        X.append(
            features[
                index
                - SEQUENCE_LENGTH:index
            ]
        )

        y.append(
            targets[index - 1]
        )

    return (
        np.asarray(
            X,
            dtype=np.float32,
        ),
        np.asarray(
            y,
            dtype=np.float32,
        ),
    )


# ============================================================
# Metrics
# ============================================================

def calculate_metrics(
    y_true,
    probabilities,
):

    y_true = (
        y_true
        .astype(np.int64)
    )

    predictions = (
        probabilities >= 0.5
    ).astype(np.int64)

    result = {

        "accuracy": float(
            accuracy_score(
                y_true,
                predictions,
            )
        ),

        "precision": float(
            precision_score(
                y_true,
                predictions,
                zero_division=0,
            )
        ),

        "recall": float(
            recall_score(
                y_true,
                predictions,
                zero_division=0,
            )
        ),

        "f1": float(
            f1_score(
                y_true,
                predictions,
                zero_division=0,
            )
        ),
    }

    if len(
        np.unique(y_true)
    ) == 2:

        result["roc_auc"] = float(
            roc_auc_score(
                y_true,
                probabilities,
            )
        )

    else:

        result["roc_auc"] = None

    result[
        "confusion_matrix"
    ] = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1],
    ).tolist()

    return result


# ============================================================
# Model evaluation
# ============================================================

def evaluate_model(
    model,
    X,
    y,
):

    model.eval()

    tensor_x = torch.tensor(
        X,
        dtype=torch.float32,
    )

    with torch.no_grad():

        logits = model(
            tensor_x
        )

        probabilities = (
            torch.sigmoid(
                logits
            )
            .cpu()
            .numpy()
        )

    return calculate_metrics(
        y,
        probabilities,
    )


# ============================================================
# Persistence baseline
# ============================================================

def persistence_baseline(
    labels,
):

    """
    Predict a future threat if the current flow
    is already an attack.

    This is deliberately simple.

    For the 3-flow horizon, this baseline predicts:

        current SYN -> future threat

        current BENIGN -> future normal
    """

    targets = make_future_target(
        labels
    )

    # Current labels corresponding to
    # each target position.
    current = labels[
        :len(targets)
    ].astype(np.int64)

    probabilities = (
        current.astype(np.float64)
    )

    return calculate_metrics(
        targets,
        probabilities,
    )


# ============================================================
# Training
# ============================================================

def train_model(
    model,
    X_train,
    y_train,
    X_validation,
    y_validation,
):

    dataset = TensorDataset(
        torch.tensor(
            X_train,
            dtype=torch.float32,
        ),
        torch.tensor(
            y_train,
            dtype=torch.float32,
        ),
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=False,
    )

    criterion = (
        nn.BCEWithLogitsLoss()
    )

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=LEARNING_RATE,
        weight_decay=WEIGHT_DECAY,
    )

    X_val = torch.tensor(
        X_validation,
        dtype=torch.float32,
    )

    y_val = torch.tensor(
        y_validation,
        dtype=torch.float32,
    )

    best_loss = float("inf")

    best_state = None

    patience_counter = 0

    print("\nTraining GRU...")

    for epoch in range(
        1,
        MAX_EPOCHS + 1,
    ):

        model.train()

        total_loss = 0.0

        for batch_x, batch_y in loader:

            optimizer.zero_grad()

            logits = model(
                batch_x
            )

            loss = criterion(
                logits,
                batch_y,
            )

            loss.backward()

            torch.nn.utils.clip_grad_norm_(
                model.parameters(),
                1.0,
            )

            optimizer.step()

            total_loss += (
                loss.item()
                * len(batch_x)
            )

        train_loss = (
            total_loss
            / len(dataset)
        )

        model.eval()

        with torch.no_grad():

            validation_logits = model(
                X_val
            )

            validation_loss = (
                criterion(
                    validation_logits,
                    y_val,
                )
                .item()
            )

        if (
            epoch == 1
            or epoch % 5 == 0
        ):

            print(
                f"Epoch {epoch:03d} | "
                f"Train Loss: "
                f"{train_loss:.5f} | "
                f"Val Loss: "
                f"{validation_loss:.5f}"
            )

        if (
            validation_loss
            < best_loss
        ):

            best_loss = (
                validation_loss
            )

            best_state = {
                key: value.detach()
                .cpu()
                .clone()

                for key, value
                in model.state_dict()
                .items()
            }

            patience_counter = 0

        else:

            patience_counter += 1

        if (
            patience_counter
            >= PATIENCE
        ):

            print(
                f"\nEarly stopping "
                f"at epoch {epoch}."
            )

            break

    if best_state is not None:

        model.load_state_dict(
            best_state
        )

    print(
        f"Best validation loss: "
        f"{best_loss:.5f}"
    )

    return model


# ============================================================
# Main
# ============================================================

def main():

    set_seed()

    print(
        f"PyTorch: "
        f"{torch.__version__}"
    )

    print(
        "Device: cpu"
    )

    df = load_dataset()

    train_df, validation_df, test_df = (
        temporal_split(df)
    )

    # --------------------------------------------------------
    # Clean each partition independently.
    # --------------------------------------------------------

    train_raw = clean_features(
        train_df
    )

    validation_raw = clean_features(
        validation_df
    )

    test_raw = clean_features(
        test_df
    )

    # --------------------------------------------------------
    # Fit scaler ONLY on training data.
    # --------------------------------------------------------

    scaler = StandardScaler()

    train_features = (
        scaler.fit_transform(
            train_raw
        )
    )

    validation_features = (
        scaler.transform(
            validation_raw
        )
    )

    test_features = (
        scaler.transform(
            test_raw
        )
    )

    train_labels = (
        train_df["current_label"]
        .to_numpy(
            dtype=np.float32
        )
    )

    validation_labels = (
        validation_df["current_label"]
        .to_numpy(
            dtype=np.float32
        )
    )

    test_labels = (
        test_df["current_label"]
        .to_numpy(
            dtype=np.float32
        )
    )

    # --------------------------------------------------------
    # Build sequences.
    # --------------------------------------------------------

    X_train, y_train = make_sequences(
        train_features,
        train_labels,
    )

    X_validation, y_validation = (
        make_sequences(
            validation_features,
            validation_labels,
        )
    )

    X_test, y_test = make_sequences(
        test_features,
        test_labels,
    )

    print("\nSequence shapes:")

    print(
        f"Train: "
        f"{X_train.shape}"
    )

    print(
        f"Validation: "
        f"{X_validation.shape}"
    )

    print(
        f"Test: "
        f"{X_test.shape}"
    )

    print("\nTarget distribution:")

    for name, target in [
        ("Train", y_train),
        ("Validation", y_validation),
        ("Test", y_test),
    ]:

        print(
            f"{name}: "
            f"Normal="
            f"{(target == 0).sum()} | "
            f"Future Threat="
            f"{(target == 1).sum()}"
        )

    # --------------------------------------------------------
    # Model
    # --------------------------------------------------------

    model = PredictiveGRU(
        input_size=len(FEATURES)
    )

    parameters = sum(
        p.numel()
        for p in model.parameters()
    )

    print(
        f"\nTrainable parameters: "
        f"{parameters:,}"
    )

    # --------------------------------------------------------
    # Train
    # --------------------------------------------------------

    model = train_model(
        model,
        X_train,
        y_train,
        X_validation,
        y_validation,
    )

    # --------------------------------------------------------
    # Evaluate
    # --------------------------------------------------------

    train_metrics = evaluate_model(
        model,
        X_train,
        y_train,
    )

    validation_metrics = (
        evaluate_model(
            model,
            X_validation,
            y_validation,
        )
    )

    test_metrics = evaluate_model(
        model,
        X_test,
        y_test,
    )

    # --------------------------------------------------------
    # Baseline
    # --------------------------------------------------------

    baseline_metrics = (
        persistence_baseline(
            test_labels
        )
    )

    # --------------------------------------------------------
    # Print results
    # --------------------------------------------------------

    print("\n")
    print("=" * 70)
    print("FINAL RESULTS")
    print("=" * 70)

    print("\nGRU - TRAIN")

    for key, value in (
        train_metrics.items()
    ):

        print(
            f"  {key}: {value}"
        )

    print("\nGRU - VALIDATION")

    for key, value in (
        validation_metrics.items()
    ):

        print(
            f"  {key}: {value}"
        )

    print("\nGRU - TEST")

    for key, value in (
        test_metrics.items()
    ):

        print(
            f"  {key}: {value}"
        )

    print(
        "\nPersistence Baseline - TEST"
    )

    for key, value in (
        baseline_metrics.items()
    ):

        print(
            f"  {key}: {value}"
        )

    # --------------------------------------------------------
    # Save model
    # --------------------------------------------------------

    checkpoint = {

        "model_state_dict":
            model.state_dict(),

        "input_size":
            len(FEATURES),

        "hidden_size":
            HIDDEN_SIZE,

        "num_layers":
            NUM_LAYERS,

        "dropout":
            DROPOUT,

        "sequence_length":
            SEQUENCE_LENGTH,

        "prediction_horizon":
            PREDICTION_HORIZON,

        "features":
            FEATURES,

        "threshold":
            0.5,

        "model_type":
            "GRU",

        "prediction_target":
            "threat_within_next_3_flows",

        "label_mapping":
            {
                "BENIGN": 0,
                "Syn": 1,
            },
    }

    torch.save(
        checkpoint,
        MODEL_PATH,
    )

    joblib.dump(
        scaler,
        SCALER_PATH,
    )

    metrics = {

        "model":
            "PyTorch GRU",

        "task":
            "predict_threat_within_next_3_flows",

        "sequence_length":
            SEQUENCE_LENGTH,

        "prediction_horizon":
            PREDICTION_HORIZON,

        "feature_count":
            len(FEATURES),

        "features":
            FEATURES,

        "dataset_rows":
            len(df),

        "train_metrics":
            train_metrics,

        "validation_metrics":
            validation_metrics,

        "test_metrics":
            test_metrics,

        "persistence_baseline_test":
            baseline_metrics,
    }

    with open(
        METRICS_PATH,
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            metrics,
            file,
            indent=2,
        )

    print("\n")
    print("=" * 70)
    print("FILES SAVED")
    print("=" * 70)

    print(
        f"Model: {MODEL_PATH}"
    )

    print(
        f"Scaler: {SCALER_PATH}"
    )

    print(
        f"Metrics: {METRICS_PATH}"
    )

    print(
        "\nM4 future-threat experiment complete."
    )


if __name__ == "__main__":
    main()