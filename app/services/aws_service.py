from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, Optional

import boto3
from dotenv import load_dotenv

load_dotenv()


class AWSService:
    def __init__(self) -> None:
        self.aws_access_key_id = os.getenv("AWS_ACCESS_KEY_ID")
        self.aws_secret_access_key = os.getenv("AWS_SECRET_ACCESS_KEY")
        self.aws_region = os.getenv("AWS_REGION")
        self.s3_bucket_name = os.getenv("S3_BUCKET_NAME")
        self.dynamodb_table_name = os.getenv("DYNAMODB_TABLE_NAME")

        missing = [
            key for key, value in {
                "AWS_ACCESS_KEY_ID": self.aws_access_key_id,
                "AWS_SECRET_ACCESS_KEY": self.aws_secret_access_key,
                "AWS_REGION": self.aws_region,
                "S3_BUCKET_NAME": self.s3_bucket_name,
                "DYNAMODB_TABLE_NAME": self.dynamodb_table_name,
            }.items() if not value
        ]
        if missing:
            raise ValueError(f"Missing environment variables: {', '.join(missing)}")

        self.s3_client = boto3.client(
            "s3",
            aws_access_key_id=self.aws_access_key_id,
            aws_secret_access_key=self.aws_secret_access_key,
            region_name=self.aws_region,
        )

        self.dynamodb = boto3.resource(
            "dynamodb",
            aws_access_key_id=self.aws_access_key_id,
            aws_secret_access_key=self.aws_secret_access_key,
            region_name=self.aws_region,
        )

        self.table = self.dynamodb.Table(self.dynamodb_table_name)

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _new_event_id() -> str:
        return str(uuid.uuid4())

    def upload_raw_payload(self, payload: Dict[str, Any]) -> Dict[str, str]:
        event_id = self._new_event_id()
        s3_key = f"raw-logs/{event_id}.json"

        body = {
            "event_id": event_id,
            "timestamp": self._utc_now(),
            "payload": payload,
        }

        self.s3_client.put_object(
            Bucket=self.s3_bucket_name,
            Key=s3_key,
            Body=json.dumps(body, default=str).encode("utf-8"),
            ContentType="application/json",
        )

        return {
            "event_id": event_id,
            "s3_key": s3_key,
        }

    def save_prediction_result(
        self,
        event_id: str,
        s3_key: str,
        prediction_result: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        metadata = metadata or {}
        risk_score = prediction_result.get("risk_score", 0.0)

        item = {
            "event_id": event_id,
            "timestamp": self._utc_now(),
            "s3_key": s3_key,
            "source_ip": str(metadata.get("Src_IP", "unknown")),
            "destination_ip": str(metadata.get("Dst_IP", "unknown")),
            "flow_id": str(metadata.get("Flow_ID", "unknown")),
            "risk_score": Decimal(str(risk_score)),
            "severity": str(prediction_result.get("severity", "Unknown")),
            "predicted_attack": str(prediction_result.get("final_label", "Unknown")),
            "executive_summary": str(prediction_result.get("executive_summary", "")),
        }

        self.table.put_item(Item=item)
        return item

    def save_full_inference_record(
        self,
        raw_payload: Dict[str, Any],
        prediction_result: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        upload_info = self.upload_raw_payload(raw_payload)
        db_item = self.save_prediction_result(
            event_id=upload_info["event_id"],
            s3_key=upload_info["s3_key"],
            prediction_result=prediction_result,
            metadata=metadata,
        )

        return {
            "event_id": upload_info["event_id"],
            "s3_key": upload_info["s3_key"],
            "dynamodb_item": db_item,
        }

    def get_recent_records(self, limit: int = 20):
        response = self.table.scan(Limit=limit)
        items = response.get("Items", [])
        items.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return items[:limit]