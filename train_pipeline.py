from __future__ import annotations

from loguru import logger

from app.services.data_preprocessing import DataPreprocessor
from app.services.feature_engineering import FeatureEngineer
from app.services.isolationforest_unsupervised_model import AnomalyDetectionModel
from app.services.randomforest_supervised_model import SupervisedThreatClassifier


def main() -> None:
    logger.info("Starting training pipeline")

    file_paths = [
        "data/raw/Tuesday.csv",
        "data/raw/Wednesday.csv",
        "data/raw/Thursday.csv",
        "data/raw/Friday.csv",
    ]

    preprocessor = DataPreprocessor(file_paths=file_paths)
    df = preprocessor.preprocess(encode_categorical=False)

    logger.info("Preprocessed dataset shape: {}", df.shape)

    feature_engineer = FeatureEngineer()
    X, y = feature_engineer.fit_transform(df)

    logger.info("Engineered feature matrix shape: {}", X.shape)

    feature_engineer.save_selected_features("trained_models/isolation_feature_columns.pkl")

    isolation_model = AnomalyDetectionModel()
    isolation_model.train(X)
    isolation_model.save_model("trained_models/isolation_forest.pkl")
    isolation_model.save_feature_columns("trained_models/isolation_feature_columns.pkl")

    if y is None:
        raise ValueError("No label column found. Supervised model cannot be trained.")

    supervised_model = SupervisedThreatClassifier()
    training_result = supervised_model.train(X, y)
    supervised_model.save_model("trained_models/random_forest.pkl")
    supervised_model.save_feature_columns("trained_models/random_forest_feature_columns.pkl")

    logger.info("Supervised training metrics: {}", training_result["metrics"])
    logger.info("Training pipeline completed successfully")


if __name__ == "__main__":
    main()