from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import numpy as np
import pandas as pd
from loguru import logger


class DataPreprocessor:
    """
    Handles loading and preprocessing of one or more network traffic CSV files.

    Responsibilities:
    - load multiple CSV files
    - merge them into one DataFrame
    - standardize column names
    - clean missing/infinite values
    - remove duplicates
    - encode categorical columns when needed
    """

    def __init__(self, file_paths: List[str]) -> None:
        if not file_paths:
            raise ValueError("At least one dataset file path must be provided.")

        self.file_paths = file_paths
        self.data: Optional[pd.DataFrame] = None

    def _validate_file_paths(self) -> None:
        """
        Ensure all dataset paths exist before loading.
        """
        missing_files = [path for path in self.file_paths if not Path(path).exists()]
        if missing_files:
            raise FileNotFoundError(f"Dataset file(s) not found: {missing_files}")

    def _standardize_column_names(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Clean and standardize column names for easier downstream handling.
        """
        df = df.copy()
        df.columns = (
            df.columns.str.strip()
            .str.replace(" ", "_", regex=False)
            .str.replace("/", "_per_", regex=False)
            .str.replace("-", "_", regex=False)
        )
        return df

    def load_data(self) -> pd.DataFrame:
        """
        Load and merge multiple CSV datasets into a single DataFrame.
        """
        self._validate_file_paths()

        dataframes: List[pd.DataFrame] = []

        for file_path in self.file_paths:
            try:
                logger.info("Loading dataset file: {}", file_path)
                df = pd.read_csv(file_path, low_memory=False)
                df = self._standardize_column_names(df)

                logger.info(
                    "Loaded file {} with shape {}",
                    file_path,
                    df.shape,
                )
                dataframes.append(df)

            except Exception as exc:
                logger.error("Failed to load file {}: {}", file_path, exc)
                raise

        if not dataframes:
            raise ValueError("No dataframes were loaded from the provided files.")

        self.data = pd.concat(dataframes, ignore_index=True)
        logger.info("Merged dataset shape: {}", self.data.shape)

        return self.data

    def remove_empty_columns(self) -> pd.DataFrame:
        """
        Drop columns that are completely empty.
        """
        if self.data is None:
            raise ValueError("Data not loaded. Call load_data() first.")

        before_cols = self.data.shape[1]
        self.data = self.data.dropna(axis=1, how="all")
        after_cols = self.data.shape[1]

        logger.info(
            "Removed {} fully empty columns",
            before_cols - after_cols,
        )

        return self.data

    def clean_numeric_values(self) -> pd.DataFrame:
        """
        Replace inf/-inf with NaN for numeric columns.
        """
        if self.data is None:
            raise ValueError("Data not loaded. Call load_data() first.")

        numeric_cols = self.data.select_dtypes(include=[np.number]).columns
        self.data[numeric_cols] = self.data[numeric_cols].replace([np.inf, -np.inf], np.nan)

        logger.info("Replaced infinite numeric values with NaN")
        return self.data

    def handle_missing_values(self) -> pd.DataFrame:
        """
        Fill missing values:
        - numeric columns -> median
        - categorical columns -> mode
        """
        if self.data is None:
            raise ValueError("Data not loaded. Call load_data() first.")

        logger.info("Handling missing values")

        numeric_cols = self.data.select_dtypes(include=[np.number]).columns
        categorical_cols = self.data.select_dtypes(include=["object"]).columns

        if len(numeric_cols) > 0:
            self.data[numeric_cols] = self.data[numeric_cols].fillna(
                self.data[numeric_cols].median()
            )

        for col in categorical_cols:
            mode_series = self.data[col].mode(dropna=True)
            fill_value = mode_series.iloc[0] if not mode_series.empty else "unknown"
            self.data[col] = self.data[col].fillna(fill_value)

        logger.info("Missing value handling completed")
        return self.data

    def normalize_label_column(self) -> pd.DataFrame:
        """
        Standardize common label column names if present.
        Example:
        - Label -> Label
        - label -> Label
        """
        if self.data is None:
            raise ValueError("Data not loaded. Call load_data() first.")

        rename_map = {}
        for column in self.data.columns:
            if column.lower() == "label":
                rename_map[column] = "Label"

        if rename_map:
            self.data = self.data.rename(columns=rename_map)
            logger.info("Normalized label column names: {}", rename_map)

        return self.data

    def remove_duplicates(self) -> pd.DataFrame:
        """
        Remove duplicate rows from the merged dataset.
        """
        if self.data is None:
            raise ValueError("Data not loaded. Call load_data() first.")

        before_shape = self.data.shape
        self.data = self.data.drop_duplicates()
        after_shape = self.data.shape

        logger.info(
            "Removed duplicates. Shape changed from {} to {}",
            before_shape,
            after_shape,
        )

        return self.data

    def encode_categorical(self, exclude_columns: Optional[List[str]] = None) -> pd.DataFrame:
        """
        One-hot encode categorical columns except excluded columns.

        Useful if you want to encode non-label categorical features.
        In many CICIDS-style datasets, most important features are already numeric.
        """
        if self.data is None:
            raise ValueError("Data not loaded. Call load_data() first.")

        exclude_columns = exclude_columns or []

        categorical_cols = [
            col
            for col in self.data.select_dtypes(include=["object"]).columns
            if col not in exclude_columns
        ]

        if not categorical_cols:
            logger.info("No categorical columns found for encoding")
            return self.data

        logger.info("Encoding categorical columns: {}", categorical_cols)

        self.data = pd.get_dummies(
            self.data,
            columns=categorical_cols,
            drop_first=True,
        )

        logger.info("Categorical encoding completed. New shape: {}", self.data.shape)
        return self.data

    def preprocess(self, encode_categorical: bool = False) -> pd.DataFrame:
        """
        Full preprocessing pipeline.

        Args:
            encode_categorical: Whether to one-hot encode categorical features.
                                Keep False by default for CICIDS-style tabular data
                                unless needed.
        """
        logger.info("Starting preprocessing pipeline")

        self.load_data()
        self.remove_empty_columns()
        self.clean_numeric_values()
        self.handle_missing_values()
        self.normalize_label_column()
        self.remove_duplicates()

        if encode_categorical:
            self.encode_categorical(exclude_columns=["Label"])

        logger.info("Preprocessing pipeline completed successfully")
        return self.data