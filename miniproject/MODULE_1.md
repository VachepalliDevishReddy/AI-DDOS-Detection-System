# Module 1 — DDoS Detection

The mini-project dashboard accepts five selected network-flow features:

- `ACK Flag Count`
- `Init_Win_bytes_forward`
- `Inbound`
- `Flow Packets/s`
- `Destination Port`

A Random Forest trained specifically on these five features predicts whether
the flow is Benign or Attack. The five values are passed directly to the
five-feature model; the application does not fabricate or derive the other
76 features used by the retained 81-feature model.

The five-feature model is stored at
`backend/ddos_rf_model_5feature.pkl`. The original 81-feature model,
`backend/ddos_rf_model.pkl`, remains unchanged and is not used by the current
Module 1 `/predict` endpoint.

Train and evaluate the five-feature model from `miniproject/backend` with:

```powershell
python train_ddos_5feature_model.py
```

The training script strips CSV column-name whitespace, validates both labels
and the five numeric features, excludes rows with missing or non-finite model
features (without imputing them), performs an 80/20 stratified split using
random state 42, reports held-out metrics and sample checks, then fits and
saves the deployment model using all valid rows.

This is manual-input dataset inference, not live network detection. The future
major-project phase can replace manual entry with packet capture, flow
generation, and automatic feature extraction.
