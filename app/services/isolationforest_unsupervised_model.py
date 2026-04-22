from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
from loguru import logger
from sklearn.ensemble import IsolationForest


class AnomalyDetectionModel:

    def __init__(
        self,
        contamination: float = 0.05,
        random_state: int = 42,
        n_estimators: int = 200,
    ) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.n_estimators = n_estimators
        self.model: Optional[IsolationForest] = None
        self.feature_columns: List[str] = []

    def _validate_dataframe(self, df: pd.DataFrame, context: str) -> None:
        """
        Validate that input DataFrame is usable.
        """
        if df is None:
            raise ValueError(f"{context}: input DataFrame is None.")

        if df.empty:
            raise ValueError(f"{context}: input DataFrame is empty.")

    def _prepare_numeric_features(
        self,
        df: pd.DataFrame,
        fit_mode: bool = False,
    ) -> pd.DataFrame:

        self._validate_dataframe(df, context="Feature preparation")

        numeric_df = df.select_dtypes(include=[np.number]).copy()

        if numeric_df.empty:
            raise ValueError("Feature preparation: no numeric columns found.")

        numeric_df.replace([np.inf, -np.inf], np.nan, inplace=True)
        numeric_df.fillna(0.0, inplace=True)

        if fit_mode:
            self.feature_columns = numeric_df.columns.tolist()
            logger.info(
                "Captured {} training feature columns",
                len(self.feature_columns),
            )
            return numeric_df

        if not self.feature_columns:
            raise ValueError(
                "Feature preparation: feature_columns not set. Train or load features first."
            )

        aligned_df = pd.DataFrame(index=numeric_df.index)

        for column in self.feature_columns:
            aligned_df[column] = numeric_df[column] if column in numeric_df.columns else 0.0

        aligned_df = aligned_df.astype(float)

        return aligned_df

    def train(self, X: pd.DataFrame) -> Dict[str, Any]:

        training_df = self._prepare_numeric_features(X, fit_mode=True)

        logger.info(
            "Training Isolation Forest with {} rows and {} features",
            training_df.shape[0],
            training_df.shape[1],
        )

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(training_df)

        logger.info("Isolation Forest training completed successfully")

        return {
            "status": "trained",
            "num_rows": int(training_df.shape[0]),
            "num_features": int(training_df.shape[1]),
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
        }

    def predict_batch(self, X: pd.DataFrame) -> Dict[str, Any]:

        if self.model is None:
            raise ValueError("Prediction failed: model is not trained or loaded.")

        prediction_df = self._prepare_numeric_features(X, fit_mode=False)

        logger.info(
            "Running Isolation Forest batch prediction on {} rows",
            prediction_df.shape[0],
        )

        predictions = self.model.predict(prediction_df)
        decision_scores = self.model.decision_function(prediction_df)

        anomaly_scores = (-decision_scores).tolist()
        is_anomaly = [prediction == -1 for prediction in predictions]

        return {
            "predictions": predictions.tolist(),
            "anomaly_scores": anomaly_scores,
            "is_anomaly": is_anomaly,
        }

    def predict_single(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:

        if self.model is None:
            raise ValueError("Prediction failed: model is not trained or loaded.")

        if not self.feature_columns:
            raise ValueError(
                "Prediction failed: feature_columns not set. Train or load features first."
            )

        row_data = {}
        for feature in self.feature_columns:
            raw_value = feature_dict.get(feature, 0.0)
            try:
                row_data[feature] = float(raw_value)
            except (TypeError, ValueError):
                row_data[feature] = 0.0

        input_df = pd.DataFrame([row_data], columns=self.feature_columns)

        result = self.predict_batch(input_df)

        return {
            "prediction": int(result["predictions"][0]),
            "anomaly_score": float(result["anomaly_scores"][0]),
            "is_anomaly": bool(result["is_anomaly"][0]),
        }

    def save_model(self, output_path: str) -> None:
        """
        Save trained model to disk.
        """
        if self.model is None:
            raise ValueError("Save failed: no trained model available.")

        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.model, output_file)
        logger.info("Saved Isolation Forest model to {}", output_path)

    def load_model(self, model_path: str) -> IsolationForest:

        model_file = Path(model_path)

        if not model_file.exists():
            raise FileNotFoundError(f"Model file not found: {model_path}")

        loaded_model = joblib.load(model_file)

        if not isinstance(loaded_model, IsolationForest):
            raise ValueError("Loaded object is not a valid IsolationForest model.")

        self.model = loaded_model
        logger.info("Loaded Isolation Forest model from {}", model_path)

        return self.model

    def save_feature_columns(self, output_path: str) -> None:

        if not self.feature_columns:
            raise ValueError("Save failed: no feature columns available.")

        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.feature_columns, output_file)
        logger.info("Saved feature columns to {}", output_path)

    def load_feature_columns(self, feature_path: str) -> List[str]:

        feature_file = Path(feature_path)

        if not feature_file.exists():
            raise FileNotFoundError(f"Feature file not found: {feature_path}")

        loaded_features = joblib.load(feature_file)

        if not isinstance(loaded_features, list):
            raise ValueError("Loaded feature columns are invalid.")

        self.feature_columns = loaded_features
        logger.info("Loaded {} feature columns", len(self.feature_columns))

        return self.feature_columns