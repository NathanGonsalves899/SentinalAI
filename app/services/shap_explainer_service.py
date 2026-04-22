from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
import shap
from loguru import logger


class ShapExplainerService:
    """
    Computes SHAP (SHapley Additive exPlanations) values for Random Forest
    predictions. Uses TreeExplainer which is optimised for tree-based models
    and runs fast enough for real-time inference.
    """

    def __init__(self) -> None:
        self.explainer: Optional[shap.TreeExplainer] = None
        self.feature_columns: List[str] = []
        self.class_names: List[str] = []

    def load(self, model: Any, feature_columns: List[str]) -> None:
        logger.info("Initialising SHAP TreeExplainer...")
        self.explainer = shap.TreeExplainer(model)
        self.feature_columns = feature_columns
        # Store class names directly from the sklearn model, not via explainer
        self.class_names = list(model.classes_)
        logger.info(
            "SHAP TreeExplainer ready. Features: {}, Classes: {}",
            len(feature_columns),
            self.class_names,
        )

    def explain(
        self,
        feature_dict: Dict[str, float],
        predicted_class: str,
        top_n: int = 5,
    ) -> Dict[str, Any]:
        if self.explainer is None:
            raise ValueError("SHAP explainer is not initialised. Call load() first.")

        if not self.feature_columns:
            raise ValueError("Feature columns not set on SHAP explainer.")

        # Build aligned input row
        row = {
            feature: float(feature_dict.get(feature, 0.0))
            for feature in self.feature_columns
        }
        input_df = pd.DataFrame([row], columns=self.feature_columns)

        # Compute SHAP values
        raw_shap = self.explainer.shap_values(input_df)

        predicted_class_str = str(predicted_class)

        # Resolve class index from stored class names
        if predicted_class_str in self.class_names:
            class_idx = self.class_names.index(predicted_class_str)
        else:
            class_idx = 0

        # Handle both shap output shapes depending on version:
        # Shape A (list): raw_shap[class_idx] has shape (1, n_features)
        # Shape B (3D array): raw_shap has shape (1, n_features, n_classes)
        if isinstance(raw_shap, list):
            class_shap = raw_shap[class_idx][0]
        else:
            class_shap = raw_shap[0, :, class_idx]

        # Sort features by absolute SHAP magnitude
        feature_shap_pairs = list(zip(self.feature_columns, class_shap))
        feature_shap_pairs.sort(key=lambda x: abs(x[1]), reverse=True)
        top_pairs = feature_shap_pairs[:top_n]

        top_features = []
        for feature_name, shap_val in top_pairs:
            direction = "increases" if shap_val > 0 else "decreases"
            top_features.append({
                "feature": feature_name,
                "shap_value": round(float(shap_val), 6),
                "direction": direction,
                "magnitude": round(abs(float(shap_val)), 6),
            })

        explanation_text = self._build_explanation_text(top_features, predicted_class_str)

        logger.info(
            "SHAP explanation computed for class '{}'. Top feature: {} (shap={:.4f})",
            predicted_class_str,
            top_features[0]["feature"] if top_features else "none",
            top_features[0]["shap_value"] if top_features else 0.0,
        )

        return {
            "predicted_class": predicted_class_str,
            "top_features": top_features,
            "explanation_text": explanation_text,
        }

    def _build_explanation_text(
        self,
        top_features: List[Dict[str, Any]],
        predicted_class: str,
    ) -> str:
        if not top_features:
            return f"The model predicted '{predicted_class}' but no dominant feature drivers could be identified."

        top = top_features[0]
        second = top_features[1] if len(top_features) > 1 else None

        feature_name_clean = top["feature"].replace("_", " ")
        direction_word = "elevated" if top["direction"] == "increases" else "suppressed"

        text = (
            f"The prediction '{predicted_class}' was most strongly driven by "
            f"{feature_name_clean} ({direction_word}, SHAP={top['shap_value']:+.4f})"
        )

        if second:
            second_name_clean = second["feature"].replace("_", " ")
            second_direction = "elevated" if second["direction"] == "increases" else "suppressed"
            text += f", followed by {second_name_clean} ({second_direction}, SHAP={second['shap_value']:+.4f})"

        text += "."
        return text

    def is_ready(self) -> bool:
        return self.explainer is not None