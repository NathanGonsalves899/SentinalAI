from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from loguru import logger
from sklearn.feature_selection import VarianceThreshold


@dataclass
class FeatureEngineeringArtifacts:
    selected_features: List[str]
    dropped_identifier_columns: List[str]
    dropped_target_columns: List[str]
    dropped_correlated_features: List[str]
    variance_kept_features: List[str]
    variance_dropped_features: List[str]


class FeatureEngineer:


    def __init__(
        self,
        correlation_threshold: float = 0.90,
        variance_threshold: float = 0.01,
        identifier_columns: Optional[List[str]] = None,
        target_columns: Optional[List[str]] = None,
    ) -> None:
        self.correlation_threshold = correlation_threshold
        self.variance_threshold = variance_threshold

        self.identifier_columns = identifier_columns or [
            "Flow_ID",
            "Source_IP",
            "Destination_IP",
            "Timestamp",
            "Src_IP",
            "Dst_IP",
        ]

        self.target_columns = target_columns or ["Label", "Attack", "attack_type"]

        self.selected_features: List[str] = []
        self.dropped_identifier_columns: List[str] = []
        self.dropped_target_columns: List[str] = []
        self.dropped_correlated_features: List[str] = []
        self.variance_kept_features: List[str] = []
        self.variance_dropped_features: List[str] = []
        self.selector: Optional[VarianceThreshold] = None

    def drop_identifier_columns(self, df: pd.DataFrame) -> pd.DataFrame:

        if df.empty:
            raise ValueError("Input DataFrame is empty.")

        columns_to_drop = [col for col in self.identifier_columns if col in df.columns]
        self.dropped_identifier_columns = columns_to_drop

        reduced_df = df.drop(columns=columns_to_drop, errors="ignore")

        logger.info(
            "Dropped {} identifier columns: {}",
            len(columns_to_drop),
            columns_to_drop,
        )

        return reduced_df

    def separate_target(
        self, df: pd.DataFrame
    ) -> Tuple[pd.DataFrame, Optional[pd.Series]]:

        available_targets = [col for col in self.target_columns if col in df.columns]

        if not available_targets:
            logger.warning("No target column found. Proceeding without labels.")
            return df, None

        target_col = available_targets[0]
        self.dropped_target_columns = [target_col]

        y = df[target_col].copy()
        X = df.drop(columns=[target_col])

        logger.info("Separated target column: {}", target_col)

        return X, y

    def remove_highly_correlated_features(self, df: pd.DataFrame) -> pd.DataFrame:

        if df.empty:
            raise ValueError("Input DataFrame is empty.")

        numeric_df = df.select_dtypes(include=[np.number]).copy()

        if numeric_df.empty:
            raise ValueError("No numeric features found for correlation analysis.")

        logger.info("Running correlation-based feature reduction")

        correlation_matrix = numeric_df.corr().abs()
        upper_triangle = correlation_matrix.where(
            np.triu(np.ones(correlation_matrix.shape), k=1).astype(bool)
        )

        to_drop = [
            column
            for column in upper_triangle.columns
            if any(upper_triangle[column] > self.correlation_threshold)
        ]

        self.dropped_correlated_features = to_drop

        reduced_df = df.drop(columns=to_drop, errors="ignore")

        logger.info(
            "Correlation reduction complete. Dropped {} features.",
            len(to_drop),
        )

        return reduced_df

    def apply_variance_threshold(self, df: pd.DataFrame) -> pd.DataFrame:

        if df.empty:
            raise ValueError("Input DataFrame is empty.")

        logger.info("Running variance threshold feature selection")

        numeric_columns = df.select_dtypes(include=[np.number]).columns.tolist()
        non_numeric_df = df.drop(columns=numeric_columns, errors="ignore")

        if not numeric_columns:
            raise ValueError("No numeric features found for variance thresholding.")

        numeric_df = df[numeric_columns].copy()

        self.selector = VarianceThreshold(threshold=self.variance_threshold)
        transformed = self.selector.fit_transform(numeric_df)

        kept_mask = self.selector.get_support()

        kept_features = [
            col for col, keep in zip(numeric_columns, kept_mask) if keep
        ]
        dropped_features = [
            col for col, keep in zip(numeric_columns, kept_mask) if not keep
        ]

        self.variance_kept_features = kept_features
        self.variance_dropped_features = dropped_features
        self.selected_features = kept_features

        reduced_numeric_df = pd.DataFrame(
            transformed,
            columns=kept_features,
            index=df.index,
        )

        final_df = pd.concat([reduced_numeric_df, non_numeric_df], axis=1)

        logger.info(
            "Variance threshold complete. Kept {} features, dropped {} features.",
            len(kept_features),
            len(dropped_features),
        )

        return final_df

    def fit_transform(
        self, df: pd.DataFrame
    ) -> Tuple[pd.DataFrame, Optional[pd.Series]]:

        logger.info("Starting feature engineering pipeline")

        df = self.drop_identifier_columns(df)
        X, y = self.separate_target(df)
        X = self.remove_highly_correlated_features(X)
        X = self.apply_variance_threshold(X)

        logger.info(
            "Feature engineering complete. Final feature count: {}",
            len(self.selected_features),
        )

        return X, y

    def save_selected_features(self, output_path: str) -> None:

        if not self.selected_features:
            raise ValueError("No selected features available to save.")

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.selected_features, output)
        logger.info("Saved selected features to {}", output_path)

    def get_artifacts(self) -> FeatureEngineeringArtifacts:

        return FeatureEngineeringArtifacts(
            selected_features=self.selected_features,
            dropped_identifier_columns=self.dropped_identifier_columns,
            dropped_target_columns=self.dropped_target_columns,
            dropped_correlated_features=self.dropped_correlated_features,
            variance_kept_features=self.variance_kept_features,
            variance_dropped_features=self.variance_dropped_features,
        )