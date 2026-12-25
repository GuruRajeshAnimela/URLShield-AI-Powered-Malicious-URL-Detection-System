"""Data cleaning, validation, and stratified splitting for URLShield."""

from __future__ import annotations

import re
from typing import Any

import pandas as pd
from sklearn.model_selection import train_test_split

ALLOWED_CLASSES = ("benign", "defacement", "phishing", "malware")

# Basic structural check: non-empty, no whitespace/control chars inside, contains dot/colon/slash
VALID_URL_PATTERN = re.compile(r"^[^\s\x00-\x1f\x7f]+$")
HAS_STRUCTURE_PATTERN = re.compile(r"[./:]")


def is_valid_url_string(value: Any) -> bool:
    """Validate that a raw value is a plausible non-empty URL string."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if len(stripped) < 3 or len(stripped) > 2048:
        return False
    if not VALID_URL_PATTERN.match(stripped):
        return False
    if not HAS_STRUCTURE_PATTERN.search(stripped):
        return False
    return True


def clean_dataset(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Clean raw dataset: drop missing/invalid URLs, normalize labels, deduplicate."""
    initial_rows = len(df)

    if "url" not in df.columns or "type" not in df.columns:
        raise ValueError(f"Expected columns 'url' and 'type', found {list(df.columns)}")

    cleaned = df[["url", "type"]].copy()
    cleaned = cleaned.dropna(subset=["url", "type"])
    after_dropna = len(cleaned)

    cleaned["url"] = cleaned["url"].astype(str).str.strip()
    cleaned["type"] = cleaned["type"].astype(str).str.strip().str.lower()

    # Keep only valid target classes
    cleaned = cleaned[cleaned["type"].isin(ALLOWED_CLASSES)]
    after_class_filter = len(cleaned)

    # Filter malformed/empty URLs
    valid_mask = cleaned["url"].map(is_valid_url_string)
    cleaned = cleaned[valid_mask]
    after_valid_url = len(cleaned)

    # Remove exact duplicates first
    cleaned = cleaned.drop_duplicates(subset=["url", "type"])
    after_exact_dedup = len(cleaned)

    # Prevent train/test leakage by ensuring unique URLs only (drop conflicting-label URLs)
    label_counts = cleaned.groupby("url")["type"].nunique()
    conflicting_urls = set(label_counts[label_counts > 1].index)
    if conflicting_urls:
        cleaned = cleaned[~cleaned["url"].isin(conflicting_urls)]
    cleaned = cleaned.drop_duplicates(subset=["url"]).reset_index(drop=True)
    final_rows = len(cleaned)

    stats = {
        "initial_rows": int(initial_rows),
        "dropped_missing": int(initial_rows - after_dropna),
        "dropped_unknown_class": int(after_dropna - after_class_filter),
        "dropped_invalid_url": int(after_class_filter - after_valid_url),
        "dropped_exact_duplicates": int(after_valid_url - after_exact_dedup),
        "dropped_conflicting_urls": int(len(conflicting_urls)),
        "final_clean_rows": int(final_rows),
        "class_distribution": {
            str(k): int(v) for k, v in cleaned["type"].value_counts().items()
        },
    }
    return cleaned, stats


def split_dataset(
    df: pd.DataFrame,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[pd.Series, pd.Series, pd.Series, pd.Series]:
    """Perform a stratified train/test split on cleaned URLs and labels."""
    X = df["url"]
    y = df["type"]
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )
    return X_train, X_test, y_train, y_test
