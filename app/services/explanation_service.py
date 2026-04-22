from __future__ import annotations

from typing import Any, Dict, List, Optional

from loguru import logger


class ExplanationService:

    def __init__(self) -> None:
        self.severity_action_map = {
            "Normal": [
                "Continue routine monitoring.",
                "No immediate containment action is required.",
            ],
            "Suspicious": [
                "Review related flows from the same source over the recent time window.",
                "Inspect firewall, IDS, and authentication logs for corroborating indicators.",
                "Apply temporary monitoring or rate limiting if suspicious activity persists.",
            ],
            "Critical": [
                "Initiate immediate triage for the affected source and destination assets.",
                "Review recent network, endpoint, and IAM activity linked to the same source.",
                "Apply containment controls such as blocking, isolation, or rate limiting where appropriate.",
                "Escalate to incident response if similar activity is observed across multiple assets or time windows.",
            ],
        }

    def _safe_get_str(self, value: Any, default: str = "unknown") -> str:
        if value is None:
            return default
        value_str = str(value).strip()
        return value_str if value_str else default

    def _safe_get_float(self, value: Any, default: float = 0.0) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    def _extract_key_metadata(self, metadata: Optional[Dict[str, Any]]) -> Dict[str, str]:
        """
        Extract reporting-relevant metadata without assuming all fields exist.
        """
        metadata = metadata or {}

        source_ip = self._safe_get_str(
            metadata.get("Src_IP") or metadata.get("Source_IP") or metadata.get("src_ip")
        )
        destination_ip = self._safe_get_str(
            metadata.get("Dst_IP") or metadata.get("Destination_IP") or metadata.get("dst_ip")
        )
        timestamp = self._safe_get_str(
            metadata.get("Timestamp") or metadata.get("timestamp")
        )
        source_port = self._safe_get_str(
            metadata.get("Src_Port") or metadata.get("Source_Port") or metadata.get("src_port")
        )
        destination_port = self._safe_get_str(
            metadata.get("Dst_Port") or metadata.get("Destination_Port") or metadata.get("dst_port")
        )
        protocol = self._safe_get_str(
            metadata.get("Protocol") or metadata.get("protocol")
        )
        flow_id = self._safe_get_str(
            metadata.get("Flow_ID") or metadata.get("Flow ID") or metadata.get("flow_id")
        )

        return {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "timestamp": timestamp,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "flow_id": flow_id,
        }

    def _infer_attack_narrative(self, final_label: str, severity: str) -> str:
        """
        Map predicted threat category into analyst-style language.
        """
        label = final_label.strip().lower()

        if "dos" in label or "ddos" in label:
            return (
                "The observed traffic pattern is consistent with denial of service style behavior, "
                "where elevated flow intensity or repeated connection activity may be used to degrade service availability."
            )

        if "brute" in label:
            return (
                "The event resembles brute force style activity, where repeated attempts may be used "
                "to gain unauthorized access through credential guessing or repeated connection trials."
            )

        if "web attack" in label:
            return (
                "The event is consistent with web application attack behavior, which may include "
                "malicious requests targeting input validation, authentication workflows, or application logic."
            )

        if "port scanning" in label or "portscan" in label:
            return (
                "The event resembles reconnaissance or port scanning behavior, suggesting an attempt "
                "to identify reachable services or exposed attack surface on the target system."
            )

        if "botnet" in label:
            return (
                "The event shows characteristics associated with botnet like coordination or malicious automated activity, "
                "which may indicate compromised infrastructure participating in broader attack behavior."
            )

        if "infiltration" in label:
            return (
                "The event is suggestive of infiltration oriented behavior, which may indicate unauthorized "
                "access attempts, internal movement, or covert malicious activity."
            )

        if "heartbleed" in label:
            return (
                "The event resembles exploit oriented traffic associated with high severity vulnerability abuse, "
                "which should be treated as potentially critical until validated."
            )

        if "unknown anomalous activity" in label:
            return (
                "The activity was not confidently matched to a known attack family, but it deviates materially "
                "from the learned baseline and should be reviewed as potentially novel or low frequency malicious behavior."
            )

        if severity == "Normal":
            return (
                "The event does not currently show strong evidence of malicious intent and is more consistent "
                "with normal or low risk network behavior."
            )

        return (
            "The activity shows suspicious characteristics that warrant review, although the available evidence "
            "does not map cleanly to a single known attack family."
        )

    def _build_model_reasoning(
        self,
        risk_result: Dict[str, Any],
    ) -> str:
        anomaly_details = risk_result.get("anomaly_details", {}) or {}
        supervised_details = risk_result.get("supervised_details", {}) or {}

        is_anomaly = bool(anomaly_details.get("is_anomaly", False))
        anomaly_risk = self._safe_get_float(anomaly_details.get("normalized_anomaly_risk"))
        predicted_label = self._safe_get_str(supervised_details.get("predicted_label"), default="unknown")
        confidence = self._safe_get_float(supervised_details.get("confidence"))

        parts: List[str] = []

        if is_anomaly:
            parts.append(
                f"The anomaly detection layer independently flagged the flow as statistically unusual, "
                f"with a normalized anomaly contribution of {anomaly_risk:.2f}/100."
            )
        else:
            parts.append(
                "The anomaly detection layer did not identify the event as strongly divergent from the learned baseline."
            )

        if predicted_label.lower() not in {"unknown", "benign", "normal"}:
            parts.append(
                f"The supervised classifier associated the event with the '{predicted_label}' threat category "
                f"at an estimated confidence of {confidence:.2%}."
            )
        elif predicted_label.lower() in {"benign", "normal"}:
            parts.append(
                f"The supervised classifier assessed the event as benign/normal with an estimated confidence of {confidence:.2%}."
            )
        else:
            parts.append(
                "The supervised classifier did not provide a strong known-threat match for this event."
            )

        return " ".join(parts)

    def _extract_feature_evidence(
        self,
        feature_values: Optional[Dict[str, Any]],
    ) -> List[str]:

        feature_values = feature_values or {}
        evidence: List[str] = []

        flow_duration = self._safe_get_float(
            feature_values.get("Flow_Duration") or feature_values.get("Flow Duration")
        )
        total_fwd_packets = self._safe_get_float(
            feature_values.get("Total_Fwd_Packet") or feature_values.get("Total Fwd Packet") or feature_values.get("Total_Fwd_Packets")
        )
        total_backward_packets = self._safe_get_float(
            feature_values.get("Total_Backward_Packets") or feature_values.get("Total_Backward Packet")
        )
        flow_bytes_per_sec = self._safe_get_float(
            feature_values.get("Flow_Bytes_per_s") or feature_values.get("Flow Bytes/s")
        )
        flow_packets_per_sec = self._safe_get_float(
            feature_values.get("Flow_Packets_per_s") or feature_values.get("Flow Packets/s")
        )
        syn_flag_count = self._safe_get_float(
            feature_values.get("SYN_Flag_Count") or feature_values.get("SYN Flag Count")
        )
        packet_length_mean = self._safe_get_float(
            feature_values.get("Packet_Length_Mean") or feature_values.get("Packet Length Mean")
        )
        packet_length_std = self._safe_get_float(
            feature_values.get("Packet_Length_Std") or feature_values.get("Packet Length Std")
        )

        if flow_packets_per_sec > 1000:
            evidence.append(
                f"Observed packet rate is elevated ({flow_packets_per_sec:.2f} packets/sec), which can indicate aggressive scanning or volumetric attack behavior."
            )

        if flow_bytes_per_sec > 1_000_000:
            evidence.append(
                f"Observed byte rate is unusually high ({flow_bytes_per_sec:.2f} bytes/sec), suggesting heavy traffic concentration or service pressure."
            )

        if syn_flag_count > 10:
            evidence.append(
                f"SYN flag activity is elevated (count={syn_flag_count:.0f}), which may be consistent with connection-flooding or repeated session initiation behavior."
            )

        if total_fwd_packets > 5000:
            evidence.append(
                f"Forward packet volume is high ({total_fwd_packets:.0f} packets), indicating sustained source-side transmission activity."
            )

        if total_backward_packets == 0 and total_fwd_packets > 100:
            evidence.append(
                "The flow shows substantial forward traffic with little or no backward response, which can be consistent with one-sided probing or disruptive traffic patterns."
            )

        if packet_length_std > 1000:
            evidence.append(
                f"Packet length variability is high (std={packet_length_std:.2f}), suggesting irregular traffic structure rather than stable routine service traffic."
            )

        if packet_length_mean > 1000:
            evidence.append(
                f"Average packet size is elevated ({packet_length_mean:.2f}), which may reflect heavy payload transfer or high-intensity traffic behavior."
            )

        if flow_duration > 0 and flow_duration < 1000 and total_fwd_packets > 500:
            evidence.append(
                "A high packet count within a short flow duration suggests burst-like activity that may reflect attack automation."
            )

        if not evidence:
            evidence.append(
                "The event was flagged primarily through model-based pattern recognition rather than one single obvious threshold breach."
            )

        return evidence

    def _build_source_context(
        self,
        metadata_fields: Dict[str, str],
        final_label: str,
    ) -> str:
        source_ip = metadata_fields["source_ip"]
        destination_ip = metadata_fields["destination_ip"]
        source_port = metadata_fields["source_port"]
        destination_port = metadata_fields["destination_port"]
        protocol = metadata_fields["protocol"]
        timestamp = metadata_fields["timestamp"]

        label = final_label.strip().lower()

        source_clause = (
            f"The suspicious activity is associated with source {source_ip}"
            if source_ip != "unknown"
            else "The suspicious activity is associated with the source side of the observed flow"
        )

        destination_clause = (
            f" targeting destination {destination_ip}"
            if destination_ip != "unknown"
            else ""
        )

        port_clause = ""
        if source_port != "unknown" or destination_port != "unknown":
            port_clause = (
                f". The flow references source port {source_port} and destination port {destination_port}"
            )

        protocol_clause = (
            f" over protocol {protocol}" if protocol != "unknown" else ""
        )

        time_clause = (
            f" at approximately {timestamp}" if timestamp != "unknown" else ""
        )

        interpretation = (
            " Repeated occurrences from the same source would strengthen the likelihood of a concentrated attack origin."
        )

        if "ddos" in label or "dos" in label:
            interpretation += (
                " If similar traffic is observed from many sources simultaneously, the pattern may be more consistent with distributed attack activity rather than a single-origin event."
            )
        elif "port" in label or "scan" in label:
            interpretation += (
                " In reconnaissance scenarios, repeated sequential targeting across multiple ports or assets would further support a scanning interpretation."
            )
        elif "brute" in label:
            interpretation += (
                " In brute-force scenarios, repeated authentication-related attempts from the same source would materially increase confidence in malicious intent."
            )

        return (
            source_clause
            + destination_clause
            + protocol_clause
            + time_clause
            + port_clause
            + "."
            + interpretation
        )

    def _build_recommended_actions(
        self,
        severity: str,
        final_label: str,
    ) -> List[str]:

        actions = list(self.severity_action_map.get(severity, []))
        label = final_label.strip().lower()

        if "ddos" in label or "dos" in label:
            actions.extend([
                "Review inbound traffic concentration, rate-limit rules, and upstream mitigation controls.",
                "Inspect whether similar flows are targeting the same service or destination asset.",
            ])

        if "web attack" in label:
            actions.extend([
                "Inspect web server, WAF, and application logs for matching requests and suspicious payload patterns.",
                "Validate whether the targeted endpoint exposed input validation or authentication weaknesses.",
            ])

        if "brute" in label:
            actions.extend([
                "Review authentication logs for repeated failures, account lockouts, or unusual login attempts.",
                "Consider temporary blocking or challenge-based controls for the originating source.",
            ])

        if "port scanning" in label or "portscan" in label:
            actions.extend([
                "Inspect firewall and IDS logs for repeated connection attempts across multiple destination ports.",
                "Assess whether the targeted host exposes unnecessary services to the source network.",
            ])

        if "unknown anomalous activity" in label:
            actions.extend([
                "Correlate the event with adjacent flows, endpoint telemetry, and recent user activity to identify whether this is novel malicious behavior or an environmental outlier.",
            ])

        # deduplicate while preserving order
        unique_actions: List[str] = []
        seen = set()
        for action in actions:
            if action not in seen:
                unique_actions.append(action)
                seen.add(action)

        return unique_actions

    def generate_explanation(
        self,
        risk_result: Dict[str, Any],
        feature_values: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:

        severity = self._safe_get_str(risk_result.get("severity"), default="Suspicious")
        final_label = self._safe_get_str(risk_result.get("final_label"), default="Suspicious Activity")
        risk_score = self._safe_get_float(risk_result.get("risk_score"))

        metadata_fields = self._extract_key_metadata(metadata)
        model_reasoning = self._build_model_reasoning(risk_result)
        feature_evidence = self._extract_feature_evidence(feature_values)
        attack_narrative = self._infer_attack_narrative(final_label, severity)
        source_context = self._build_source_context(metadata_fields, final_label)
        recommended_actions = self._build_recommended_actions(severity, final_label)

        executive_summary = (
            f"The event was assessed as {severity} with a risk score of {risk_score:.2f}/100. "
            f"The most likely classification is '{final_label}'. {attack_narrative}"
        )

        technical_findings = (
            f"{model_reasoning} "
            f"Supporting evidence includes: {' '.join(feature_evidence)}"
        )

        analyst_narrative = (
            f"{executive_summary} "
            f"{technical_findings} "
            f"{source_context}"
        )

        explanation = {
            "executive_summary": executive_summary,
            "technical_findings": technical_findings,
            "source_context": source_context,
            "recommended_actions": recommended_actions,
            "analyst_narrative": analyst_narrative,
            "evidence": {
                "feature_evidence": feature_evidence,
                "metadata": metadata_fields,
            },
        }

        logger.info(
            "Generated explanation | severity={} label={} risk_score={}",
            severity,
            final_label,
            risk_score,
        )

        return explanation