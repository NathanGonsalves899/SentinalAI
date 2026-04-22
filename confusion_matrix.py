"""
generate_confusion_matrix.py

Run from the project root:
    python generate_confusion_matrix.py

Loads the trained Random Forest model, re-runs the same train/test split
used during training, and saves a confusion matrix image to:
    outputs/confusion_matrix.png
"""

from __future__ import annotations

import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.model_selection import train_test_split

from app.services.data_preprocessing import DataPreprocessor
from app.services.feature_engineering import FeatureEngineer


# ── CONFIG ────────────────────────────────────────────────────────────────────
FILE_PATHS = [
    "data/raw/Tuesday.csv",
    "data/raw/Wednesday.csv",
    "data/raw/Thursday.csv",
    "data/raw/Friday.csv",
]

MODEL_PATH        = "trained_models/random_forest.pkl"
FEATURES_PATH     = "trained_models/random_forest_feature_columns.pkl"
OUTPUT_DIR        = "outputs"
OUTPUT_PATH       = os.path.join(OUTPUT_DIR, "confusion_matrix.png")
RANDOM_STATE      = 42
TEST_SIZE         = 0.20
MIN_SAMPLES_CLASS = 100


def normalize_labels(y: pd.Series) -> pd.Series:
    label_map = {
        "BENIGN":                        "BENIGN",
        "DoS Hulk":                      "DoS",
        "DoS GoldenEye":                 "DoS",
        "DoS Slowloris":                 "DoS",
        "DoS Slowhttptest":              "DoS",
        "DDoS":                          "DoS",
        "PortScan":                      "Port Scanning",
        "Portscan":                      "Port Scanning",
        "FTP-Patator":                   "Brute Force",
        "SSH-Patator":                   "Brute Force",
        "Web Attack - Brute Force":      "Web Attack",
        "Web Attack - XSS":              "Web Attack",
        "Web Attack - Sql Injection":    "Web Attack",
        "Web Attack - SQL Injection":    "Web Attack",
        "Bot":                           "Botnet",
        "Botnet":                        "Botnet",
        "Infiltration":                  "Infiltration",
        "Heartbleed":                    "Heartbleed",
    }
    return y.astype(str).str.strip().replace(label_map)


def main() -> None:
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # ── Load and preprocess data ──────────────────────────────────────────────
    print("Loading and preprocessing data...")
    preprocessor = DataPreprocessor(file_paths=FILE_PATHS)
    df = preprocessor.preprocess(encode_categorical=False)

    # ── Feature engineering ───────────────────────────────────────────────────
    print("Running feature engineering...")
    feature_engineer = FeatureEngineer()
    X, y = feature_engineer.fit_transform(df)

    # ── Normalize labels and filter rare classes ──────────────────────────────
    y = normalize_labels(y)
    class_counts = y.value_counts()
    keep_classes = class_counts[class_counts >= MIN_SAMPLES_CLASS].index
    mask = y.isin(keep_classes)
    X = X.loc[mask]
    y = y.loc[mask]

    # ── Align features to model's feature columns ─────────────────────────────
    print("Loading model and feature columns...")
    model          = joblib.load(MODEL_PATH)
    feature_cols   = joblib.load(FEATURES_PATH)
    numeric_X      = X.select_dtypes(include=[np.number])
    X_aligned      = numeric_X.reindex(columns=feature_cols, fill_value=0.0)

    # ── Reproduce the exact train/test split ──────────────────────────────────
    print("Reproducing train/test split...")
    _, X_test, _, y_test = train_test_split(
        X_aligned,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    # ── Generate predictions ──────────────────────────────────────────────────
    print(f"Running predictions on {len(X_test):,} test samples...")
    y_pred = model.predict(X_test)

    # ── Classification report ─────────────────────────────────────────────────
    print("\n── Classification Report ──────────────────────────────────────────")
    print(classification_report(y_test, y_pred, zero_division=0))

    # ── Confusion matrix ──────────────────────────────────────────────────────
    labels     = sorted(y_test.unique().tolist())
    cm         = confusion_matrix(y_test, y_pred, labels=labels)
    cm_norm    = cm.astype(float) / cm.sum(axis=1, keepdims=True)  # row-normalised

    # ── Plot ──────────────────────────────────────────────────────────────────
    print("\nGenerating confusion matrix plot...")
    n          = len(labels)
    fig, ax    = plt.subplots(figsize=(14, 11))
    fig.patch.set_facecolor("#F5F7FA")
    ax.set_facecolor("#F5F7FA")

    # Color map: dark navy for high values, light for low
    cmap = plt.cm.Blues
    im   = ax.imshow(cm_norm, interpolation="nearest", cmap=cmap, vmin=0, vmax=1)

    # Colorbar
    cbar = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.04)
    cbar.set_label("Recall (row-normalised)", fontsize=11, color="#444444")
    cbar.ax.yaxis.set_tick_params(color="#444444")
    plt.setp(cbar.ax.yaxis.get_ticklabels(), color="#444444")

    # Tick labels
    ax.set_xticks(range(n))
    ax.set_yticks(range(n))
    ax.set_xticklabels(labels, rotation=40, ha="right", fontsize=10, color="#333333")
    ax.set_yticklabels(labels, fontsize=10, color="#333333")

    # Cell annotations — show count and normalised %
    thresh = 0.5
    for i in range(n):
        for j in range(n):
            val_norm  = cm_norm[i, j]
            val_count = cm[i, j]
            color     = "white" if val_norm > thresh else "#1A1A1A"
            ax.text(
                j, i,
                f"{val_norm:.0%}\n({val_count:,})",
                ha="center", va="center",
                fontsize=8, color=color, fontweight="bold" if i == j else "normal"
            )

    # Labels and title
    ax.set_xlabel("Predicted Label", fontsize=13, labelpad=14, color="#333333")
    ax.set_ylabel("True Label", fontsize=13, labelpad=14, color="#333333")
    ax.set_title(
        "Random Forest Classifier — Confusion Matrix\n"
        "CIC-IDS2017 Dataset  ·  345,628 Test Samples  ·  13 Classes",
        fontsize=14, fontweight="bold", color="#0D2B4E", pad=18
    )

    # Spine styling
    for spine in ax.spines.values():
        spine.set_edgecolor("#CCCCCC")

    plt.tight_layout()
    plt.savefig(OUTPUT_PATH, dpi=180, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close()

    print(f"\nConfusion matrix saved to: {OUTPUT_PATH}")
    print("Done.")


if __name__ == "__main__":
    main()