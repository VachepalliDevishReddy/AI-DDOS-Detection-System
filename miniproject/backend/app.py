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


# ============================================================
# INITIALIZE FLASK APP
# ============================================================

app = Flask(__name__)

CORS(app)


# ============================================================
# MODULE 1: DDoS DETECTION MODEL
# ============================================================

MODEL_PATH = os.path.join(
    os.path.dirname(__file__),
    'ddos_rf_model_5feature.pkl'
)

DEMO_DATASET_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..',
        'dataset',
        'balanced_syn.csv'
    )
)

MODEL_LOAD_ERROR = None


try:

    model = joblib.load(
        MODEL_PATH
    )

    print("Model loaded successfully!")

except Exception as e:

    MODEL_LOAD_ERROR = str(e)

    print(
        f"Error loading model: {e}"
    )

    model = None


# ============================================================
# ENDPOINT 1: GENERAL HEALTH CHECK
# ============================================================

@app.route(
    '/health',
    methods=['GET']
)
def health():

    if model is None:
        return jsonify({
            'status': 'degraded',
            'model_loaded': False,
            'error': MODEL_LOAD_ERROR,
            'model_type': 'Random Forest Classifier',
            'model_version': '5-feature-v1',
            'feature_count': 5,
            'feature_names': [
                'ACK Flag Count',
                'Init_Win_bytes_forward',
                'Inbound',
                'Flow Packets/s',
                'Destination Port'
            ]
        }), 503

    return jsonify({
        'status': 'healthy',
        'model_loaded': True,
        'model_type': 'Random Forest Classifier',
        'model_version': '5-feature-v1',
        'feature_count': len(model.feature_names_in_),
        'feature_names': list(model.feature_names_in_)
    }), 200


# ============================================================
# MODULE 1: MODEL FEATURE SCHEMA
# ============================================================

def _feature_group_name(feature):
    group_names = {
        'ACK Flag Count': 'TCP Flags',
        'Init_Win_bytes_forward': 'Header / Window Features',
        'Inbound': 'Direction / Protocol Features',
        'Flow Packets/s': 'Packet Rates',
        'Destination Port': 'Flow Information',
    }
    return group_names.get(feature, 'Other Model Features')


@app.route(
    '/predict/features',
    methods=['GET']
)
def predict_features():
    if model is None:
        return jsonify({
            'status': 'error',
            'error': 'Random Forest model is unavailable.'
        }), 503

    if not hasattr(model, 'feature_names_in_'):
        return jsonify({
            'status': 'error',
            'error': 'The Random Forest model does not expose its required feature names.'
        }), 503

    feature_names = list(model.feature_names_in_)
    groups = {}
    for feature in feature_names:
        group_name = _feature_group_name(str(feature))
        groups.setdefault(group_name, []).append(feature)

    group_order = [
        'Flow Information',
        'Packet Rates',
        'TCP Flags',
        'Header / Window Features',
        'Direction / Protocol Features',
        'Other Model Features',
    ]

    return jsonify({
        'status': 'success',
        'feature_count': len(feature_names),
        'features': feature_names,
        'groups': [
            {
                'name': group_name,
                'features': groups[group_name]
            }
            for group_name in group_order
            if group_name in groups
        ]
    }), 200


# ============================================================
# OPTIONAL DATASET DEMONSTRATION ENDPOINTS
# ============================================================

def _demo_dataset_context():
    if model is None:
        raise RuntimeError(
            'Random Forest model is unavailable.'
        )

    if not hasattr(model, 'feature_names_in_'):
        raise RuntimeError(
            'The Random Forest model does not expose its required feature names.'
        )

    dataset = pd.read_csv(DEMO_DATASET_PATH)
    normalized_columns = {}

    for column in dataset.columns:
        normalized_name = str(column).strip()
        if normalized_name in normalized_columns:
            raise ValueError(
                'Dataset contains ambiguous columns after trimming whitespace: '
                f'{normalized_name}.'
            )
        normalized_columns[normalized_name] = column

    feature_names = list(model.feature_names_in_)
    missing_features = [
        feature
        for feature in feature_names
        if str(feature).strip() not in normalized_columns
    ]
    if missing_features:
        preview = ', '.join(str(name) for name in missing_features[:10])
        if len(missing_features) > 10:
            preview += ', ...'
        raise ValueError(
            f'Dataset is missing {len(missing_features)} of '
            f'{len(feature_names)} required model features after trimming '
            f'column names: {preview}.'
        )

    label_columns = [
        column
        for normalized_name, column in normalized_columns.items()
        if normalized_name.lower() in {'label', 'class', 'target'}
    ]
    if len(label_columns) != 1:
        raise ValueError(
            'Dataset must contain exactly one label column named Label, '
            'Class, or Target.'
        )

    return dataset, normalized_columns, feature_names, label_columns[0]


def _feature_values_from_row(row, normalized_columns, feature_names):
    raw_values = [
        row[normalized_columns[str(feature).strip()]]
        for feature in feature_names
    ]
    numeric_values = pd.to_numeric(
        pd.Series(raw_values),
        errors='coerce'
    ).to_numpy(dtype=float)

    if not np.isfinite(numeric_values).all():
        raise ValueError(
            'The selected dataset sample contains missing, non-numeric, '
            'or non-finite required feature values.'
        )

    return {
        feature: float(value)
        for feature, value in zip(feature_names, numeric_values)
    }


def _find_demo_samples(dataset, normalized_columns, feature_names, label_column):
    samples = {}
    attack_fallback = None
    label_values = dataset[label_column]

    for row_index in range(len(dataset)):
        label_value = label_values.iloc[row_index]
        if pd.isna(label_value):
            continue

        label = str(label_value).strip()
        normalized_label = label.casefold()
        if not label:
            continue

        if normalized_label == 'benign':
            sample_key = 'benign'
            sample_type = 'BENIGN'
        elif 'syn' in normalized_label:
            sample_key = 'attack'
            sample_type = 'SYN / Attack'
        elif normalized_label not in {'benign', 'normal'} and attack_fallback is None:
            sample_key = 'attack'
            sample_type = 'SYN / Attack'
        else:
            continue

        try:
            _feature_values_from_row(
                dataset.iloc[row_index],
                normalized_columns,
                feature_names
            )
        except ValueError:
            continue

        sample = {
            'id': f'{sample_key}-row-{row_index}',
            'sample_type': sample_type,
            'label': label
        }
        if sample_key == 'benign' and 'benign' not in samples:
            samples['benign'] = (row_index, sample)
        elif sample_key == 'attack' and 'syn' in normalized_label:
            if 'attack' not in samples:
                samples['attack'] = (row_index, sample)
        elif sample_key == 'attack' and attack_fallback is None:
            attack_fallback = (row_index, sample)

        if 'benign' in samples and 'attack' in samples:
            break

    if 'attack' not in samples and attack_fallback is not None:
        samples['attack'] = attack_fallback

    return {
        sample_type: samples[sample_type]
        for sample_type in ('benign', 'attack')
        if sample_type in samples
    }


@app.route(
    '/predict/samples',
    methods=['GET']
)
def predict_samples():
    try:
        dataset, normalized_columns, feature_names, label_column = (
            _demo_dataset_context()
        )
        samples = _find_demo_samples(
            dataset,
            normalized_columns,
            feature_names,
            label_column
        )
        if not samples:
            raise ValueError(
                'Dataset contains no complete, finite demonstration samples.'
            )

        return jsonify({
            'status': 'success',
            'samples': [
                sample
                for _, sample in samples.values()
            ]
        }), 200
    except Exception as e:
        print(f'Dataset demonstration sample error: {e}')
        return jsonify({
            'status': 'error',
            'error': f'Unable to load dataset demonstration samples: {e}'
        }), 500


# ============================================================
# MODULE 1: DDOS DATASET SAMPLE PREDICTION
# ============================================================

@app.route(
    '/predict/sample',
    methods=['POST']
)
def predict_sample():
    if model is None:
        return jsonify({
            'status': 'error',
            'error': 'Random Forest model is unavailable; no prediction was made.',
            'model_error': MODEL_LOAD_ERROR
        }), 503

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({
            'status': 'error',
            'error': 'JSON object is required.'
        }), 400

    sample_id = data.get('sample_id')
    if not isinstance(sample_id, str) or not sample_id:
        return jsonify({
            'status': 'error',
            'error': 'A valid sample_id is required.'
        }), 400

    try:
        dataset, normalized_columns, feature_names, label_column = (
            _demo_dataset_context()
        )
        samples = _find_demo_samples(
            dataset,
            normalized_columns,
            feature_names,
            label_column
        )
        selected_sample = next(
            (
                (row_index, sample)
                for row_index, sample in samples.values()
                if sample['id'] == sample_id
            ),
            None
        )
        if selected_sample is None:
            return jsonify({
                'status': 'error',
                'error': 'The selected demonstration sample is unavailable.'
            }), 404

        row_index, sample = selected_sample
        feature_values = _feature_values_from_row(
            dataset.iloc[row_index],
            normalized_columns,
            feature_names
        )
        input_df = pd.DataFrame(
            [feature_values],
            columns=feature_names
        )
        predicted_label = str(model.predict(input_df)[0])
        class_code = 0 if predicted_label == 'BENIGN' else 1
        prediction = 'Benign' if class_code == 0 else 'Attack'
        probabilities = model.predict_proba(input_df)[0]
        confidence = float(
            round(
                np.max(probabilities) * 100,
                2
            )
        )

        return jsonify({
            'status': 'success',
            'prediction': prediction,
            'confidence': confidence,
            'class_code': class_code,
            'selected_sample_type': sample['sample_type'],
            'sample_id': sample['id']
        }), 200
    except Exception as e:
        print(f'Dataset demonstration prediction error: {e}')
        return jsonify({
            'status': 'error',
            'error': f'Unable to analyze the selected dataset sample: {e}'
        }), 500


# ============================================================
# MODULE 1: COMPATIBILITY PREDICTION ENDPOINT
# ============================================================

@app.route(
    '/predict',
    methods=['POST']
)
def predict():

    if model is None:

        return jsonify({

            'status':
                'error',

            'error':
                'Random Forest model is unavailable; no prediction was made.',

            'model_error':
                MODEL_LOAD_ERROR

        }), 500


    try:

        data = request.get_json()


        if not isinstance(
            data,
            dict
        ):

            return jsonify({

                'status':
                    'error',

                'error':
                    'JSON object is required'

            }), 400


        # ----------------------------------------------------
        # Retrieve the exact feature names required by the trained model.
        # ----------------------------------------------------

        if not hasattr(model, "feature_names_in_"):
            return jsonify({
                'status': 'error',
                'error': (
                    'The model does not expose its training feature names. '
                    'A complete ordered feature vector is required; '
                    'no prediction was made.'
                )
            }), 400

        feature_names = model.feature_names_in_


        print(
            "\n--- Incoming DDoS "
            "Prediction Request ---"
        )


        print(
            "Model expects feature columns like:",
            list(
                feature_names[:10]
            )
        )


        # ----------------------------------------------------
        # Validate all trained features rather than fabricating missing values.
        # ----------------------------------------------------

        supplied_features = {}
        for key, val in data.items():
            if not isinstance(key, str):
                continue

            normalized_key = key.strip()
            matching_feature = next(
                (
                    feature
                    for feature in feature_names
                    if feature.strip() == normalized_key
                ),
                None
            )
            if matching_feature is not None:
                supplied_features[matching_feature] = val

        missing_features = [
            feature
            for feature in feature_names
            if feature not in supplied_features
        ]

        feature_values = {}
        invalid_features = []
        for feature in feature_names:
            if feature not in supplied_features:
                continue

            value = supplied_features[feature]
            if isinstance(value, bool):
                invalid_features.append(feature)
                continue

            try:
                numeric_value = float(value)
            except (TypeError, ValueError):
                invalid_features.append(feature)
                continue

            if not np.isfinite(numeric_value):
                invalid_features.append(feature)
                continue
            feature_values[feature] = numeric_value

        if missing_features or invalid_features:
            messages = []
            if missing_features:
                messages.append(
                    'Missing required features: '
                    + ', '.join(str(feature) for feature in missing_features)
                )
            if invalid_features:
                messages.append(
                    'Invalid numeric or non-finite values for features: '
                    + ', '.join(str(feature) for feature in invalid_features)
                )
            return jsonify({
                'status': 'error',
                'error': ' '.join(messages) + ' No prediction was made.',
                'missing_fields': missing_features,
                'invalid_fields': invalid_features
            }), 400

        input_df = pd.DataFrame(
            [feature_values],
            columns=feature_names
        )

        predicted_label = str(model.predict(input_df)[0])
        class_code = 0 if predicted_label == 'BENIGN' else 1
        prediction = 'Benign' if class_code == 0 else 'Attack'
        probabilities = model.predict_proba(input_df)[0]
        confidence = float(
            round(
                np.max(probabilities) * 100,
                2
            )
        )


        result = {
            'prediction': prediction,
            'confidence': confidence,
            'class_code': class_code
        }
        return jsonify({
            'status': 'success',
            **result,
            'results': [result]
        }), 200


    except Exception as e:

        print(
            f"Prediction Error Details: {e}"
        )


        return jsonify({

            'status':
                'error',

            'error':
                str(e)

        }), 400


# ============================================================
# MODULE 2: DEVICE / TRAFFIC FINGERPRINTING
# ============================================================

@app.route(
    '/fingerprint',
    methods=['POST']
)
def fingerprint():

    try:

        data = request.get_json()


        if not isinstance(
            data,
            dict
        ):

            return jsonify({

                'status':
                    'error',

                'error':
                    'JSON object is required'

            }), 400


        print(
            "\n--- Incoming "
            "Fingerprinting Request ---"
        )


        print(
            "Received features:",
            data
        )


        result = (
            calculate_fingerprint_score(
                data
            )
        )


        return jsonify({

            'status':
                'success',

            'module':
                'Device/Traffic Fingerprinting',

            'results': [

                result

            ]

        }), 200


    except Exception as e:

        print(
            f"Fingerprint Error Details: {e}"
        )


        return jsonify({

            'status':
                'error',

            'error':
                str(e)

        }), 400


# ============================================================
# MODULE 2 HEALTH CHECK
# ============================================================

@app.route(
    '/fingerprint/health',
    methods=['GET']
)
def fingerprint_health_endpoint():

    return jsonify(
        fingerprint_health()
    ), 200


# ============================================================
# MODULE 3: BEHAVIORAL ANALYTICS
# ============================================================

@app.route(
    '/behavior',
    methods=['POST']
)
def behavior():

    try:

        data = request.get_json()


        if not isinstance(
            data,
            dict
        ):

            return jsonify({

                'status':
                    'error',

                'error':
                    'JSON object is required'

            }), 400


        print(
            "\n--- Incoming "
            "Behavioral Analytics Request ---"
        )


        print(
            "Received data:",
            data
        )


        result = calculate_behavior(
            data
        )


        return jsonify({

            'status':
                'success',

            'module':
                'Behavioral Analytics',

            'results': [

                result

            ]

        }), 200


    except Exception as e:

        print(
            "Behavioral Analytics "
            f"Error Details: {e}"
        )


        return jsonify({

            'status':
                'error',

            'error':
                str(e)

        }), 400


# ============================================================
# MODULE 3 HEALTH CHECK
# ============================================================

@app.route(
    '/behavior/health',
    methods=['GET']
)
def behavioral_health_endpoint():

    return jsonify(
        behavioral_health()
    ), 200


# ============================================================
# METRICS
# ============================================================

@app.route(
    '/metrics',
    methods=['GET']
)
def metrics():

    return jsonify({
        'status': 'unavailable',
        'message': 'Verified evaluation metrics are not currently available.'
    }), 200


# ============================================================
# START FLASK SERVER
# ============================================================

if __name__ == '__main__':

    app.run(

        host='0.0.0.0',

        port=5000,

        debug=True

    )