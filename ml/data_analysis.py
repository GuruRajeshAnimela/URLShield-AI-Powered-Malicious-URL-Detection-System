"""Dataset inspection and exploratory data analysis for URLShield."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_CANDIDATES = [
    PROJECT_ROOT / "dataset" / "malicious_phish.csv",
    PROJECT_ROOT / "malicious_phish.csv",
]
MODELS_DIR = Path(__file__).resolve().parent / "models"


def find_dataset_path(custom_path: str | Path | None = None) -> Path:
    """Locate the dataset CSV file without modifying the original file."""
    if custom_path is not None:
        path = Path(custom_path)
        if path.exists():
            return path
        raise FileNotFoundError(f"Dataset not found at specified path: {path}")

    for candidate in DEFAULT_DATASET_CANDIDATES:
        if candidate.exists():
            return candidate

    dataset_dir = PROJECT_ROOT / "dataset"
    if dataset_dir.exists():
        csv_files = sorted(dataset_dir.glob("*.csv"))
        if csv_files:
            return csv_files[0]

    root_csvs = sorted(PROJECT_ROOT.glob("*malicious*.csv"))
    if root_csvs:
        return root_csvs[0]

    raise FileNotFoundError(
        "Could not locate malicious_phish.csv in dataset/ or project root."
    )


def analyze_dataset(dataset_path: str | Path | None = None) -> dict[str, Any]:
    """Inspect dataset shape, missing values, duplicates, invalid URLs, and imbalance."""
    path = find_dataset_path(dataset_path)
    df = pd.read_csv(path, dtype=str, keep_default_na=False)

    # Re-read missing counts properly with default NA handling too
    df_na = pd.read_csv(path)
    missing_values = {col: int(df_na[col].isna().sum()) for col in df_na.columns}

    total_rows, total_cols = df_na.shape
    columns = list(df_na.columns)

    if "url" not in df_na.columns or "type" not in df_na.columns:
        raise ValueError(
            f"Expected columns 'url' and 'type', found: {columns}"
        )

    url_series = df_na["url"].astype("string")
    type_series = df_na["type"].astype("string")

    empty_or_whitespace = int(
        url_series.isna().sum() + url_series.dropna().str.strip().eq("").sum()
    )
    # Check basic URL validity (must contain a non-space character and at least one dot or scheme or localhost)
    stripped = url_series.fillna("").str.strip()
    invalid_urls = int(
        (stripped == "").sum()
        + ((stripped != "") & (~stripped.str.contains(r"[\.\:/]", regex=True))).sum()
    )

    duplicate_urls = int(df_na.duplicated(subset=["url"]).sum())
    exact_duplicate_rows = int(df_na.duplicated().sum())

    # Check conflicting labels for the same URL
    url_label_nunique = df_na.dropna(subset=["url", "type"]).groupby("url")["type"].nunique()
    conflicting_label_urls = int((url_label_nunique > 1).sum())

    class_counts = {
        str(k): int(v) for k, v in type_series.value_counts(dropna=False).items()
    }
    class_percentages = {
        k: round((v / total_rows) * 100, 2) if total_rows else 0.0
        for k, v in class_counts.items()
    }

    non_null_counts = [v for k, v in class_counts.items() if k != "nan" and v > 0]
    imbalance_ratio = (
        round(max(non_null_counts) / min(non_null_counts), 2)
        if len(non_null_counts) >= 2
        else 1.0
    )

    resolved_path = path.resolve()
    try:
        display_path = resolved_path.relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        display_path = resolved_path.name

    summary: dict[str, Any] = {
        "dataset_path": display_path,
        "rows": int(total_rows),
        "columns": int(total_cols),
        "column_names": columns,
        "missing_values": missing_values,
        "duplicate_urls": duplicate_urls,
        "exact_duplicate_rows": exact_duplicate_rows,
        "conflicting_label_urls": conflicting_label_urls,
        "empty_or_whitespace_urls": empty_or_whitespace,
        "invalid_urls": invalid_urls,
        "class_distribution": class_counts,
        "class_percentages": class_percentages,
        "imbalance_ratio_majority_to_minority": imbalance_ratio,
    }
    return summary


def print_analysis_report(summary: dict[str, Any]) -> None:
    """Print a human-readable dataset analysis report."""
    print("=" * 60)
    print("URLShield Dataset Analysis Report")
    print("=" * 60)
    print(f"Dataset Path          : {summary['dataset_path']}")
    print(f"Rows x Columns        : {summary['rows']:,} x {summary['columns']}")
    print(f"Columns               : {summary['column_names']}")
    print(f"Missing Values        : {summary['missing_values']}")
    print(f"Duplicate URLs        : {summary['duplicate_urls']:,}")
    print(f"Exact Duplicate Rows  : {summary['exact_duplicate_rows']:,}")
    print(f"Conflicting Label URLs: {summary['conflicting_label_urls']:,}")
    print(f"Empty/Whitespace URLs : {summary['empty_or_whitespace_urls']:,}")
    print(f"Invalid URLs          : {summary['invalid_urls']:,}")
    print(f"Imbalance Ratio       : {summary['imbalance_ratio_majority_to_minority']}x")
    print("Class Distribution:")
    for cls, count in summary["class_distribution"].items():
        pct = summary["class_percentages"].get(cls, 0.0)
        print(f"  - {cls:<12}: {count:>8,} ({pct:>5.2f}%)")
    print("=" * 60)


def main() -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    summary = analyze_dataset()
    print_analysis_report(summary)
    out_file = MODELS_DIR / "dataset_analysis.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"Saved analysis summary to {out_file}")


if __name__ == "__main__":
    main()
