from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


FEATURE_NAMES = [
    'ACK Flag Count',
    'Init_Win_bytes_forward',
    'Inbound',
    'Flow Packets/s',
    'Destination Port',
]
EXPECTED_LABELS = {'BENIGN', 'Syn'}
RANDOM_STATE = 42
TEST_SIZE = 0.2
MODEL_PATH = Path(__file__).resolve().parent / 'ddos_rf_model_5feature.pkl'
DATASET_PATH = Path(__file__).resolve().parents[1] / 'dataset' / 'balanced_syn.csv'


def load_training_data():
    dataset = pd.read_csv(DATASET_PATH)
    original_shape = dataset.shape
    dataset.columns = [str(column).strip() for column in dataset.columns]

    if dataset.columns.duplicated().any():
        duplicate_names = dataset.columns[dataset.columns.duplicated()].tolist()
        raise ValueError(
            f'Dataset has duplicate columns after trimming whitespace: {duplicate_names}'
        )

    required_columns = [*FEATURE_NAMES, 'Label']
    missing_columns = [
        name
        for name in required_columns
        if name not in dataset.columns
    ]
    if missing_columns:
        raise ValueError(
            f'Dataset is missing required columns: {missing_columns}'
        )

    labels = dataset['Label'].astype('string').str.strip()
    unexpected_labels = sorted(
        set(labels.dropna().unique()) - EXPECTED_LABELS
    )
    if unexpected_labels or labels.isna().any():
        raise ValueError(
            'Dataset labels must contain only BENIGN and Syn with no missing '
            f'labels; unexpected={unexpected_labels}, missing={int(labels.isna().sum())}.'
        )

    raw_features = dataset[FEATURE_NAMES]
    numeric_features = raw_features.apply(pd.to_numeric, errors='coerce')
    non_numeric = {
        feature: int(
            (
                raw_features[feature].notna()
                & numeric_features[feature].isna()
            ).sum()
        )
        for feature in FEATURE_NAMES
    }
    feature_values = numeric_features.to_numpy(dtype=float)
    finite_rows = np.isfinite(feature_values).all(axis=1)
    missing_rows = numeric_features.isna().any(axis=1).to_numpy()
    invalid_rows = ~finite_rows

    print(f'Dataset shape: {original_shape}')
    print(f'Label distribution before cleaning: {labels.value_counts().to_dict()}')
    print(f'Total missing cells in original dataset: {int(dataset.isna().sum().sum())}')
    print(f'Non-numeric values in selected features: {non_numeric}')
    print(f'Rows with missing selected feature values: {int(missing_rows.sum())}')
    print(f'Rows with non-finite selected feature values: {int(invalid_rows.sum())}')
    print(f'Duplicate rows in original dataset: {int(dataset.duplicated().sum())}')
    print(
        'Invalid selected-feature rows excluded by label: '
        f'{labels[invalid_rows].value_counts().to_dict()}'
    )

    clean_x = numeric_features.loc[finite_rows].astype(float)
    clean_y = labels.loc[finite_rows].astype(str)
    if clean_x.empty:
        raise ValueError('No complete finite rows remain for model training.')

    zero_variance = [
        feature
        for feature in FEATURE_NAMES
        if clean_x[feature].nunique(dropna=True) <= 1
    ]
    if zero_variance:
        raise ValueError(
            f'These model features have zero variance after cleaning: {zero_variance}'
        )

    print(f'Usable row count: {len(clean_x)}')
    print(f'Class distribution after cleaning: {clean_y.value_counts().to_dict()}')
    print('Selected-feature statistics by class (clean finite rows):')
    print(
        clean_x.assign(Label=clean_y)
        .groupby('Label')[FEATURE_NAMES]
        .agg(['min', 'median', 'mean', 'max'])
        .to_string()
    )
    print(f'Zero-variance features: {zero_variance}')

    return clean_x, clean_y


def main():
    features, labels = load_training_data()
    x_train, x_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=labels,
    )

    evaluation_model = RandomForestClassifier(
        n_estimators=300,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    evaluation_model.fit(x_train, y_train)
    predictions = evaluation_model.predict(x_test)

    print(f'Train rows: {len(x_train)}')
    print(f'Test rows: {len(x_test)}')
    print(f'Train class distribution: {y_train.value_counts().to_dict()}')
    print(f'Test class distribution: {y_test.value_counts().to_dict()}')
    print(f'Accuracy: {accuracy_score(y_test, predictions):.6f}')
    print(
        'Macro precision: '
        f'{precision_score(y_test, predictions, average="macro", zero_division=0):.6f}'
    )
    print(
        'Macro recall: '
        f'{recall_score(y_test, predictions, average="macro", zero_division=0):.6f}'
    )
    print(
        'Macro F1-score: '
        f'{f1_score(y_test, predictions, average="macro", zero_division=0):.6f}'
    )
    print(
        'Confusion matrix (rows=true, columns=predicted; BENIGN, Syn):\n'
        f'{confusion_matrix(y_test, predictions, labels=["BENIGN", "Syn"])}'
    )

    sanity_rows = [
        (int(labels[labels == 'BENIGN'].index[0]), 'BENIGN'),
        (int(labels[labels == 'Syn'].index[0]), 'Syn'),
        (int(x_test.index[0]), str(y_test.loc[x_test.index[0]])),
    ]
    for row_index, expected_label in sanity_rows:
        row = features.loc[[row_index], FEATURE_NAMES]
        predicted_label = str(evaluation_model.predict(row)[0])
        probabilities = evaluation_model.predict_proba(row)[0]
        confidence = float(np.max(probabilities) * 100)
        print({
            'sanity_row_index': row_index,
            'expected_label': expected_label,
            'prediction': predicted_label,
            'confidence_percent': round(confidence, 2),
            'correct': predicted_label == expected_label,
            'held_out_test_row': row_index in x_test.index,
        })

    deployment_model = RandomForestClassifier(
        n_estimators=300,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    deployment_model.fit(features, labels)
    joblib.dump(deployment_model, MODEL_PATH)
    print(f'Saved five-feature model: {MODEL_PATH}')


if __name__ == '__main__':
    main()
