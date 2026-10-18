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
    'ddos_rf_model.pkl'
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
            'model_input_note': (
                'The manual-input interface is a prototype. '
                'The trained model requires its full feature vector.'
            )
        }), 503

    return jsonify({
        'status': 'healthy',
        'model_loaded': True,
        'model_input_note': (
            'The manual-input interface is a prototype. '
            'The trained model requires its full feature vector.'
        )
    }), 200


# ============================================================
# MODULE 1: DDOS PREDICTION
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
            matching_features = [
                feature
                for feature in feature_names
                if feature.strip() == normalized_key
            ]
            if matching_features:
                supplied_features[matching_features[0]] = val

        missing_features = [
            feature
            for feature in feature_names
            if feature not in supplied_features
        ]
        if missing_features:
            preview = ', '.join(missing_features[:10])
            if len(missing_features) > 10:
                preview += ', ...'
            return jsonify({
                'status': 'error',
                'error': (
                    'This manual-input prototype does not provide the full '
                    f'model feature vector. Missing {len(missing_features)} '
                    f'of {len(feature_names)} features: {preview}. '
                    'No prediction was made.'
                )
            }), 400

        try:
            feature_values = {
                feature: float(supplied_features[feature])
                for feature in feature_names
            }
        except (TypeError, ValueError) as e:
            return jsonify({
                'status': 'error',
                'error': f'Model feature values must be numeric: {e}'
            }), 400

        if not all(np.isfinite(value) for value in feature_values.values()):
            return jsonify({
                'status': 'error',
                'error': 'Model feature values must be finite numbers.'
            }), 400

        input_df = pd.DataFrame(
            [feature_values],
            columns=feature_names
        )

        prediction = int(model.predict(input_df)[0])
        probabilities = model.predict_proba(input_df)[0]
        confidence = float(
            round(
                np.max(probabilities) * 100,
                2
            )
        )


        return jsonify({

            'status':
                'success',

            'results': [

                {

                    'prediction':

                        'Attack'

                        if prediction == 1

                        else 'Benign',

                    'confidence':
                        confidence,

                    'class_code':
                        prediction

                }

            ]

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