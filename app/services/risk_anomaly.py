from __future__ import annotations

from typing import Any, Dict, Optional

from loguru import logger


class RiskScorer:

    def __init__(
        self,
        anomaly_weight: float = 0.45,
        supervised_weight: float = 0.55,
    ) -> None:
        total_weight = anomaly_weight + supervised_weight
        if total_weight <= 0:
            raise ValueError("Model weights must sum to a positive value.")

        self.anomaly_weight = anomaly_weight / total_weight
        self.supervised_weight = supervised_weight / total_weight

    def normalize_anomaly_score(self, anomaly_score: float) -> float:

        capped_score = max(0.0, min(anomaly_score, 1.0))
        normalized_score = capped_score * 100.0
        return round(normalized_score, 2)

    def compute_supervised_risk(
        self,
        predicted_label: Optional[str],
        confidence: Optional[float],
    ) -> float:

        if predicted_label is None:
            return 0.0

        safe_label = predicted_label.strip().lower()

        if safe_label in {"benign", "normal"}:
            base_risk = 5.0
        elif safe_label in {"port scanning", "portscan"}:
            base_risk = 55.0
        elif safe_label in {"brute force", "web attack"}:
            base_risk = 75.0
        elif safe_label in {"dos", "ddos", "botnet", "infiltration", "heartbleed"}:
            base_risk = 90.0
        else:
            base_risk = 70.0

        confidence_value = 0.0 if confidence is None else max(0.0, min(confidence, 1.0))
        adjusted_risk = base_risk * (0.5 + 0.5 * confidence_value)

        return round(min(adjusted_risk, 100.0), 2)

    def determine_severity(
        self,
        risk_score: float,
        is_anomaly: bool,
        predicted_label: Optional[str],
    ) -> str:

        safe_label = (predicted_label or "").strip().lower()

        if safe_label in {"benign", "normal"} and not is_anomaly and risk_score < 35:
            return "Normal"

        if risk_score >= 75:
            return "Critical"

        if risk_score >= 35 or is_anomaly:
            return "Suspicious"

        return "Normal"

    def determine_final_label(
        self,
        is_anomaly: bool,
        predicted_label: Optional[str],
        severity: str,
    ) -> str:

        if severity == "Normal":
            return "Normal Traffic"

        if predicted_label and predicted_label.strip().lower() not in {"benign", "normal"}:
            return predicted_label

        if is_anomaly:
            return "Unknown Anomalous Activity"

        return "Suspicious Activity"

    def score(
        self,
        anomaly_result: Dict[str, Any],
        supervised_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:

        anomaly_score_raw = float(anomaly_result.get("anomaly_score", 0.0))
        is_anomaly = bool(anomaly_result.get("is_anomaly", False))

        predicted_label: Optional[str] = None
        confidence: Optional[float] = None
        class_probabilities: Dict[str, float] = {}

        if supervised_result:
            predicted_label = supervised_result.get("predicted_label")
            confidence = supervised_result.get("confidence")
            class_probabilities = supervised_result.get("class_probabilities", {}) or {}

        anomaly_risk = self.normalize_anomaly_score(anomaly_score_raw)
        supervised_risk = self.compute_supervised_risk(predicted_label, confidence)

        if supervised_result:
            combined_risk = (
                anomaly_risk * self.anomaly_weight
                + supervised_risk * self.supervised_weight
            )
        else:
            combined_risk = anomaly_risk

        combined_risk = round(min(max(combined_risk, 0.0), 100.0), 2)

        severity = self.determine_severity(
            risk_score=combined_risk,
            is_anomaly=is_anomaly,
            predicted_label=predicted_label,
        )

        final_label = self.determine_final_label(
            is_anomaly=is_anomaly,
            predicted_label=predicted_label,
            severity=severity,
        )

        result = {
            "risk_score": combined_risk,
            "severity": severity,
            "final_label": final_label,
            "anomaly_details": {
                "raw_anomaly_score": round(anomaly_score_raw, 6),
                "normalized_anomaly_risk": anomaly_risk,
                "is_anomaly": is_anomaly,
            },
            "supervised_details": {
                "predicted_label": predicted_label,
                "confidence": confidence,
                "supervised_risk": supervised_risk,
                "class_probabilities": class_probabilities,
            },
        }

        logger.info(
            "Risk scoring complete | risk_score={} severity={} final_label={}",
            result["risk_score"],
            result["severity"],
            result["final_label"],
        )

        return result