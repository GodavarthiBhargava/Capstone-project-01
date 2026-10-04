"""
Model Training Script for AI Risk Engine.
Trains a RandomForestRegressor on extracted features X = [S, C, A, E, T],
evaluates regression metrics (MAE, RMSE, R²),
and serializes the trained model to risk_model.joblib along with complete metadata.
"""

import os
import sys
import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import numpy as np
import joblib
from sklearn.ensemble import RandomForestRegressor
from sklearn.model_selection import train_test_split
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score

from ai_risk_engine.validation import validate_dataset
from ai_risk_engine.feature_engineering import extract_feature_matrix, get_feature_names
from ai_risk_engine.baseline_target import generate_targets_for_dataset


def train_risk_model(
    input_path: str = "scans/processed/enriched-findings.json",
    model_output_dir: str = "ai_risk_engine/model",
    test_size: float = 0.20,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Train and export the RandomForestRegressor risk scoring model.
    Returns:
        Metadata dictionary summarizing training results.
    """
    print("=" * 65)
    print("AI Risk Engine — Model Training Pipeline (Day 3)")
    print("=" * 65)

    # 1. Load Enriched Findings
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Input findings file not found at: {input_path}")

    print(f"[*] Loading enriched findings from: {input_path}")
    with open(input_path, "r", encoding="utf-8") as f:
        findings = json.load(f)

    print(f"    -> Loaded {len(findings)} findings.")

    # 2. Validate Dataset
    print("[*] Running data validation...")
    val_report = validate_dataset(findings)
    print(f"    -> Status: {val_report['status']}")
    print(f"    -> Valid findings: {val_report['valid_findings']}/{val_report['total_findings']}")
    print(f"    -> Findings without native CVSS (handled via severity fallback): {val_report['missing_cvss_count']}")

    if val_report["invalid_findings_count"] > 0:
        raise ValueError(f"Validation failed on {val_report['invalid_findings_count']} findings.")

    # 3. Extract Feature Matrix X = [S, C, A, E, T]
    print("[*] Performing feature engineering...")
    X, feature_dicts = extract_feature_matrix(findings)
    feature_names = get_feature_names()
    print(f"    -> Feature matrix shape: {X.shape} (N={X.shape[0]}, Features={X.shape[1]})")
    print(f"    -> Features: {feature_names}")

    # 4. Generate Target Vector y (Bootstrap Ground Truth)
    print("[*] Generating deterministic baseline risk targets...")
    y = generate_targets_for_dataset(feature_dicts)
    print(f"    -> Target range: min={y.min():.2f}, max={y.max():.2f}, mean={y.mean():.2f}")

    # 5. Train / Test Split
    print(f"[*] Splitting dataset (Train={1-test_size:.0%}, Test={test_size:.0%}, random_state={random_state})...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state
    )
    print(f"    -> Train samples: {len(X_train)}")
    print(f"    -> Test samples : {len(X_test)}")

    # 6. Train RandomForestRegressor
    print("[*] Training RandomForestRegressor(n_estimators=200, random_state=42)...")
    regressor = RandomForestRegressor(
        n_estimators=200,
        random_state=random_state,
        n_jobs=-1,
    )
    regressor.fit(X_train, y_train)

    # 7. Evaluate Model
    y_pred_test = regressor.predict(X_test)
    y_pred_test_clipped = np.clip(y_pred_test, 0.0, 10.0)

    mae = float(mean_absolute_error(y_test, y_pred_test_clipped))
    rmse = float(np.sqrt(mean_squared_error(y_test, y_pred_test_clipped)))
    r2 = float(r2_score(y_test, y_pred_test_clipped))

    print("\n[*] Model Evaluation on Test Set:")
    print(f"    - MAE  : {mae:.4f}")
    print(f"    - RMSE : {rmse:.4f}")
    print(f"    - R²   : {r2:.4f}")

    # Feature Importances
    importances = {
        name: round(float(imp), 4)
        for name, imp in zip(feature_names, regressor.feature_importances_)
    }
    print("\n[*] Feature Importances:")
    for name, imp in sorted(importances.items(), key=lambda x: x[1], reverse=True):
        print(f"    - {name:<22}: {imp:.4f} ({imp*100:.1f}%)")

    # 8. Save Model and Metadata
    os.makedirs(model_output_dir, exist_ok=True)
    model_file_path = os.path.join(model_output_dir, "risk_model.joblib")
    metadata_file_path = os.path.join(model_output_dir, "model_metadata.json")

    joblib.dump(regressor, model_file_path)
    print(f"\n[+] Serialized model saved to: {model_file_path}")

    metadata = {
        "model_type": "RandomForestRegressor",
        "library": "scikit-learn",
        "parameters": {
            "n_estimators": 200,
            "random_state": random_state,
            "n_jobs": -1,
        },
        "feature_names": feature_names,
        "feature_importances": importances,
        "sample_counts": {
            "total": len(X),
            "train": len(X_train),
            "test": len(X_test),
        },
        "evaluation_metrics": {
            "mae": round(mae, 4),
            "rmse": round(rmse, 4),
            "r2": round(r2, 4),
        },
        "training_timestamp": datetime.now(timezone.utc).isoformat(),
        "training_source_file": input_path,
        "label_strategy": "deterministic_composite_bootstrap",
        "label_notes": (
            "Model is bootstrap-trained using a transparent 5-dimensional domain baseline. "
            "No historical human analyst triage labels were present in the automated scanner dataset. "
            "Designed for fine-tuning/retraining once remediation ticketing records or triage labels are captured."
        ),
    }

    with open(metadata_file_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[+] Model metadata saved to: {metadata_file_path}")
    print("=" * 65)

    return metadata


if __name__ == "__main__":
    train_risk_model()
