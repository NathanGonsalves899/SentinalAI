from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from loguru import logger
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


class SupervisedThreatClassifier:


    def __init__(
        self,
        n_estimators: int = 200,
        max_depth: Optional[int] = None,
        min_samples_split: int = 2,
        min_samples_leaf: int = 1,
        random_state: int = 42,
        test_size: float = 0.2,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.min_samples_leaf = min_samples_leaf
        self.random_state = random_state
        self.test_size = test_size

        self.model: Optional[RandomForestClassifier] = None
        self.feature_columns: List[str] = []
        self.class_names: List[str] = []

    def normalize_labels(self, y: pd.Series) -> pd.Series:

        label_map = {
            "BENIGN": "BENIGN",
            "DoS Hulk": "DoS",
            "DoS GoldenEye": "DoS",
            "DoS Slowloris": "DoS",
            "DoS Slowhttptest": "DoS",
            "DDoS": "DoS",
            "PortScan": "Port Scanning",
            "Portscan": "Port Scanning",
            "FTP-Patator": "Brute Force",
            "SSH-Patator": "Brute Force",
            "Web Attack - Brute Force": "Web Attack",
            "Web Attack - XSS": "Web Attack",
            "Web Attack - Sql Injection": "Web Attack",
            "Web Attack - SQL Injection": "Web Attack",
            "Bot": "Botnet",
            "Botnet": "Botnet",
            "Infiltration": "Infiltration",
            "Heartbleed": "Heartbleed",
        }

        normalized = y.astype(str).str.strip().replace(label_map)
        logger.info("Normalized label space from {} unique labels to {}", y.nunique(), normalized.nunique())
        return normalized

    def filter_rare_classes(
        self,
        X: pd.DataFrame,
        y: pd.Series,
        min_samples_per_class: int = 100,
    ) -> Tuple[pd.DataFrame, pd.Series]:

        class_counts = y.value_counts()
        keep_classes = class_counts[class_counts >= min_samples_per_class].index

        filtered_mask = y.isin(keep_classes)
        X_filtered = X.loc[filtered_mask].copy()
        y_filtered = y.loc[filtered_mask].copy()

        logger.info(
            "Filtered rare classes. Remaining samples: {}, classes: {}",
            len(X_filtered),
            y_filtered.nunique(),
        )

        return X_filtered, y_filtered

    def prepare_training_data(
        self,
        X: pd.DataFrame,
        y: pd.Series,
        min_samples_per_class: int = 100,
    ) -> Tuple[pd.DataFrame, pd.Series]:

        if X.empty:
            raise ValueError("Training features are empty.")
        if y.empty:
            raise ValueError("Training labels are empty.")

        y_clean = self.normalize_labels(y)
        X_clean, y_clean = self.filter_rare_classes(
            X=X,
            y=y_clean,
            min_samples_per_class=min_samples_per_class,
        )

        numeric_X = X_clean.select_dtypes(include=[np.number]).copy()
        if numeric_X.empty:
            raise ValueError("No numeric features available for supervised training.")

        self.feature_columns = numeric_X.columns.tolist()
        self.class_names = sorted(y_clean.unique().tolist())

        logger.info(
            "Prepared supervised training data with {} samples, {} features, {} classes",
            numeric_X.shape[0],
            numeric_X.shape[1],
            y_clean.nunique(),
        )

        return numeric_X, y_clean

    def train(
        self,
        X: pd.DataFrame,
        y: pd.Series,
        min_samples_per_class: int = 100,
    ) -> Dict[str, Any]:

        X_prepared, y_prepared = self.prepare_training_data(
            X=X,
            y=y,
            min_samples_per_class=min_samples_per_class,
        )

        X_train, X_test, y_train, y_test = train_test_split(
            X_prepared,
            y_prepared,
            test_size=self.test_size,
            random_state=self.random_state,
            stratify=y_prepared,
        )

        logger.info(
            "Training Random Forest with {} training samples and {} test samples",
            X_train.shape[0],
            X_test.shape[0],
        )

        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            min_samples_split=self.min_samples_split,
            min_samples_leaf=self.min_samples_leaf,
            random_state=self.random_state,
            n_jobs=-1,
            class_weight="balanced_subsample",
        )
        self.model.fit(X_train, y_train)

        y_pred = self.model.predict(X_test)

        metrics = {
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "balanced_accuracy": float(balanced_accuracy_score(y_test, y_pred)),
            "precision_weighted": float(precision_score(y_test, y_pred, average="weighted", zero_division=0)),
            "recall_weighted": float(recall_score(y_test, y_pred, average="weighted", zero_division=0)),
            "f1_weighted": float(f1_score(y_test, y_pred, average="weighted", zero_division=0)),
            "num_classes": int(y_prepared.nunique()),
            "num_features": int(X_prepared.shape[1]),
            "num_samples": int(X_prepared.shape[0]),
        }

        logger.info("Supervised model training completed: {}", metrics)

        return {
            "metrics": metrics,
            "classification_report": classification_report(y_test, y_pred, zero_division=0),
        }

    def predict_single(
        self,
        feature_dict: Dict[str, float],
        feature_order: List[str],
    ) -> Dict[str, Any]:

        if self.model is None:
            raise ValueError("Supervised model is not loaded or trained.")

        row = {feature: float(feature_dict.get(feature, 0.0)) for feature in feature_order}
        input_df = pd.DataFrame([row], columns=feature_order)

        prediction = self.model.predict(input_df)[0]
        probabilities = self.model.predict_proba(input_df)[0]

        top_index = int(np.argmax(probabilities))
        confidence = float(probabilities[top_index])

        return {
            "predicted_label": str(prediction),
            "confidence": confidence,
            "class_probabilities": {
                str(label): float(prob)
                for label, prob in zip(self.model.classes_, probabilities)
            },
        }

    def get_feature_importance(self, top_n: int = 10) -> List[Dict[str, Any]]:

        if self.model is None:
            raise ValueError("Supervised model is not loaded or trained.")

        if not self.feature_columns:
            raise ValueError("Feature columns are not available.")

        importances = self.model.feature_importances_
        importance_df = pd.DataFrame(
            {
                "feature": self.feature_columns,
                "importance": importances,
            }
        ).sort_values(by="importance", ascending=False)

        top_features = importance_df.head(top_n)

        return top_features.to_dict(orient="records")

    def save_model(self, output_path: str) -> None:

        if self.model is None:
            raise ValueError("No trained supervised model available to save.")

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.model, output)
        logger.info("Saved supervised model to {}", output_path)

    def load_model(self, model_path: str) -> RandomForestClassifier:

        model_file = Path(model_path)
        if not model_file.exists():
            raise FileNotFoundError(f"Supervised model file not found: {model_path}")

        self.model = joblib.load(model_file)
        logger.info("Loaded supervised model from {}", model_path)
        return self.model

    def save_feature_columns(self, output_path: str) -> None:

        if not self.feature_columns:
            raise ValueError("No feature columns available to save.")

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.feature_columns, output)
        logger.info("Saved supervised feature columns to {}", output_path)

    @staticmethod
    def load_feature_columns(path: str) -> List[str]:

        feature_file = Path(path)
        if not feature_file.exists():
            raise FileNotFoundError(f"Feature columns file not found: {path}")

        feature_columns = joblib.load(feature_file)

        if not isinstance(feature_columns, list):
            raise ValueError("Feature columns file is invalid.")

        return feature_columns