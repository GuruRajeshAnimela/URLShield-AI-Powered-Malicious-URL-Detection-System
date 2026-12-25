"""Model evaluation utilities for URLShield."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)


def evaluate_model(
    model: Any,
    X_test: Any,
    y_test: Any,
    labels: list[str],
) -> dict[str, Any]:
    """Compute comprehensive classification metrics for a fitted model."""
    y_pred = model.predict(X_test)

    accuracy = float(accuracy_score(y_test, y_pred))
    prec_w, rec_w, f1_w, _ = precision_recall_fscore_support(
        y_test, y_pred, average="weighted", zero_division=0
    )
    prec_m, rec_m, f1_m, _ = precision_recall_fscore_support(
        y_test, y_pred, average="macro", zero_division=0
    )

    report_dict = classification_report(
        y_test,
        y_pred,
        labels=labels,
        output_dict=True,
        zero_division=0,
    )
    report_text = classification_report(
        y_test,
        y_pred,
        labels=labels,
        zero_division=0,
    )

    cm = confusion_matrix(y_test, y_pred, labels=labels)

    per_class: dict[str, dict[str, float | int]] = {}
    for cls in labels:
        cls_metrics = report_dict.get(cls, {})
        per_class[cls] = {
            "precision": round(float(cls_metrics.get("precision", 0.0)), 4),
            "recall": round(float(cls_metrics.get("recall", 0.0)), 4),
            "f1_score": round(float(cls_metrics.get("f1-score", 0.0)), 4),
            "support": int(cls_metrics.get("support", 0)),
        }

    phishing_recall = per_class.get("phishing", {}).get("recall", 0.0)
    malware_recall = per_class.get("malware", {}).get("recall", 0.0)

    # Composite selection score prioritizing macro F1 and phishing/malware recall
    selection_score = (
        0.40 * float(f1_m)
        + 0.25 * float(phishing_recall)
        + 0.25 * float(malware_recall)
        + 0.10 * float(f1_w)
    )

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(float(prec_w), 4),
        "recall": round(float(rec_w), 4),
        "f1_score": round(float(f1_w), 4),
        "macro_precision": round(float(prec_m), 4),
        "macro_recall": round(float(rec_m), 4),
        "macro_f1": round(float(f1_m), 4),
        "phishing_recall": round(float(phishing_recall), 4),
        "malware_recall": round(float(malware_recall), 4),
        "selection_score": round(float(selection_score), 4),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": labels,
            "matrix": np.asarray(cm, dtype=int).tolist(),
        },
        "classification_report": report_text,
    }
