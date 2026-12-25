"""Train, compare, and persist URL classification models for URLShield."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from ml.data_analysis import analyze_dataset, find_dataset_path, print_analysis_report
from ml.evaluate import evaluate_model
from ml.feature_extraction import MODEL_FEATURE_NAMES, extract_features_matrix
from ml.preprocessing import ALLOWED_CLASSES, clean_dataset, split_dataset

import pandas as pd

MODELS_DIR = Path(__file__).resolve().parent / "models"


def build_candidate_models(random_state: int = 42) -> dict[str, Any]:
    """Instantiate the three candidate ML models with imbalance handling."""
    return {
        "Random Forest": RandomForestClassifier(
            n_estimators=120,
            max_depth=28,
            min_samples_split=4,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=random_state,
            n_jobs=-1,
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=24,
            min_samples_split=6,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=random_state,
        ),
        "Logistic Regression": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "classifier",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
    }


def train_and_select(dataset_path: str | Path | None = None) -> dict[str, Any]:
    """Run full training, comparison, model selection, and artifact saving."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Inspect raw dataset
    analysis = analyze_dataset(dataset_path)
    print_analysis_report(analysis)
    with open(MODELS_DIR / "dataset_analysis.json", "w", encoding="utf-8") as f:
        json.dump(analysis, f, indent=2)

    # 2. Load and clean dataset
    resolved_path = find_dataset_path(dataset_path)
    raw_df = pd.read_csv(resolved_path)
    cleaned_df, cleaning_stats = clean_dataset(raw_df)
    print(f"Cleaned dataset rows: {cleaning_stats['final_clean_rows']:,}")
    print(f"Cleaned class distribution: {cleaning_stats['class_distribution']}")

    # 3. Stratified train/test split BEFORE any feature scaling/fitting (zero leakage)
    X_train_urls, X_test_urls, y_train_str, y_test_str = split_dataset(
        cleaned_df, test_size=0.2, random_state=42
    )

    label_encoder = LabelEncoder()
    label_encoder.fit(list(ALLOWED_CLASSES))
    y_train = label_encoder.transform(y_train_str)
    y_test = label_encoder.transform(y_test_str)
    class_labels = list(label_encoder.classes_)

    # 4. Extract deterministic lexical/structural URL features
    print("Extracting URL features for train and test splits...", flush=True)
    t0 = time.perf_counter()
    X_train = extract_features_matrix(X_train_urls, MODEL_FEATURE_NAMES)
    X_test = extract_features_matrix(X_test_urls, MODEL_FEATURE_NAMES)
    print(
        f"Feature extraction completed in {time.perf_counter() - t0:.2f}s "
        f"(shape: {X_train.shape}, {X_test.shape})",
        flush=True,
    )

    # 5. Train & evaluate candidate models
    candidates = build_candidate_models(random_state=42)
    comparison_results: dict[str, Any] = {}
    trained_models: dict[str, Any] = {}

    for model_name, model in candidates.items():
        print(f"\nTraining {model_name}...")
        start_time = time.perf_counter()
        model.fit(X_train, y_train)
        train_seconds = round(time.perf_counter() - start_time, 2)

        # Evaluate using string labels for readable reports
        y_pred_int = model.predict(X_test)
        y_pred_str = label_encoder.inverse_transform(y_pred_int)

        # Wrap predict to return string labels inside evaluate_model
        class _StringLabelWrapper:
            def __init__(self, inner: Any, encoder: LabelEncoder) -> None:
                self._inner = inner
                self._encoder = encoder

            def predict(self, X: Any) -> np.ndarray:
                return self._encoder.inverse_transform(self._inner.predict(X))

        metrics = evaluate_model(
            _StringLabelWrapper(model, label_encoder),
            X_test,
            y_test_str.to_numpy(),
            labels=class_labels,
        )
        metrics["training_time_seconds"] = train_seconds
        comparison_results[model_name] = metrics
        trained_models[model_name] = model

        print(
            f"{model_name} -> Accuracy: {metrics['accuracy']:.4f} | "
            f"Macro F1: {metrics['macro_f1']:.4f} | "
            f"Weighted F1: {metrics['f1_score']:.4f} | "
            f"Phishing Recall: {metrics['phishing_recall']:.4f} | "
            f"Malware Recall: {metrics['malware_recall']:.4f} | "
            f"Selection Score: {metrics['selection_score']:.4f} "
            f"({train_seconds}s)"
        )
        print(metrics["classification_report"])

    # 6. Select best model using composite selection score (Macro F1 + Phishing/Malware Recall)
    best_model_name = max(
        comparison_results,
        key=lambda name: comparison_results[name]["selection_score"],
    )
    best_model = trained_models[best_model_name]
    best_metrics = comparison_results[best_model_name]

    print("=" * 60)
    print(f"Selected Best Model: {best_model_name}")
    print(f"Selection Score    : {best_metrics['selection_score']:.4f}")
    print(f"Accuracy           : {best_metrics['accuracy']:.4f}")
    print(f"Weighted Precision : {best_metrics['precision']:.4f}")
    print(f"Weighted Recall    : {best_metrics['recall']:.4f}")
    print(f"Weighted F1-score  : {best_metrics['f1_score']:.4f}")
    print(f"Phishing Recall    : {best_metrics['phishing_recall']:.4f}")
    print(f"Malware Recall     : {best_metrics['malware_recall']:.4f}")
    print("=" * 60)

    # 7. Save trained model, preprocessing artifacts, and evaluation metadata
    joblib.dump(best_model, MODELS_DIR / "best_model.joblib", compress=3)
    joblib.dump(label_encoder, MODELS_DIR / "label_encoder.joblib")
    joblib.dump(MODEL_FEATURE_NAMES, MODELS_DIR / "feature_names.joblib")

    metadata: dict[str, Any] = {
        "model_name": best_model_name,
        "status": "ready",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_rows_raw": cleaning_stats["initial_rows"],
        "dataset_rows_clean": cleaning_stats["final_clean_rows"],
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "feature_count": len(MODEL_FEATURE_NAMES),
        "feature_names": MODEL_FEATURE_NAMES,
        "categories": class_labels,
        "cleaning_stats": cleaning_stats,
        "accuracy": best_metrics["accuracy"],
        "precision": best_metrics["precision"],
        "recall": best_metrics["recall"],
        "f1_score": best_metrics["f1_score"],
        "macro_precision": best_metrics["macro_precision"],
        "macro_recall": best_metrics["macro_recall"],
        "macro_f1": best_metrics["macro_f1"],
        "phishing_recall": best_metrics["phishing_recall"],
        "malware_recall": best_metrics["malware_recall"],
        "selection_score": best_metrics["selection_score"],
        "per_class_metrics": best_metrics["per_class"],
        "confusion_matrix": best_metrics["confusion_matrix"],
        "model_comparison": {
            name: {
                k: v
                for k, v in vals.items()
                if k != "classification_report"
            }
            for name, vals in comparison_results.items()
        },
    }

    with open(MODELS_DIR / "model_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"Saved model artifacts and metadata to {MODELS_DIR}")
    return metadata


if __name__ == "__main__":
    train_and_select()
