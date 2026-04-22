from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from typing import Dict, Any

from app.services.isolationforest_unsupervised_model import AnomalyDetectionModel
from app.services.randomforest_supervised_model import SupervisedThreatClassifier
from app.services.risk_anomaly import RiskScorer
from app.services.explanation_service import ExplanationService
from app.services.shap_explainer_service import ShapExplainerService
from app.services.aws_service import AWSService


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

isolation_model = AnomalyDetectionModel()
supervised_model = SupervisedThreatClassifier()
risk_scorer = RiskScorer()
explanation_service = ExplanationService()
shap_explainer = ShapExplainerService()


@app.get("/")
def home():
    return {"message": "Cloud AI Threat Detection API is running"}


@app.post("/load-models")
def load_models():
    try:
        print("STEP 1: loading isolation model")
        isolation_model.load_model("trained_models/isolation_forest.pkl")

        print("STEP 2: loading isolation feature columns")
        isolation_model.load_feature_columns("trained_models/isolation_feature_columns.pkl")

        print("STEP 3: loading random forest model")
        supervised_model.load_model("trained_models/random_forest.pkl")

        print("STEP 4: loading random forest feature columns")
        supervised_model.feature_columns = supervised_model.load_feature_columns(
            "trained_models/random_forest_feature_columns.pkl"
        )

        print("STEP 5: initialising SHAP explainer")
        shap_explainer.load(
            model=supervised_model.model,
            feature_columns=supervised_model.feature_columns,
        )

        print("STEP 6: done")
        return {"message": "Models loaded successfully"}

    except Exception as e:
        print("LOAD MODELS ERROR:", e)
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict")
def predict(data: Dict[str, Any]):
    try:
        raw_features = data.get("features", {})
        metadata = data.get("metadata", {})

        if not raw_features:
            raise HTTPException(status_code=400, detail="No features provided.")

        if not isolation_model.feature_columns:
            raise HTTPException(status_code=500, detail="Isolation model feature columns not loaded.")

        if not supervised_model.feature_columns:
            raise HTTPException(status_code=500, detail="Supervised model feature columns not loaded.")

        isolation_features = {
            feature: raw_features.get(feature, 0.0)
            for feature in isolation_model.feature_columns
        }

        supervised_features = {
            feature: raw_features.get(feature, 0.0)
            for feature in supervised_model.feature_columns
        }

        anomaly_result = isolation_model.predict_single(isolation_features)

        supervised_result = supervised_model.predict_single(
            feature_dict=supervised_features,
            feature_order=supervised_model.feature_columns,
        )

        risk_result = risk_scorer.score(
            anomaly_result=anomaly_result,
            supervised_result=supervised_result,
        )

        explanation = explanation_service.generate_explanation(
            risk_result=risk_result,
            feature_values=raw_features,
            metadata=metadata,
        )

        # SHAP explanation — model-faithful feature attribution
        shap_result = None
        if shap_explainer.is_ready():
            try:
                shap_result = shap_explainer.explain(
                    feature_dict=supervised_features,
                    predicted_class=supervised_result.get("predicted_label", "unknown"),
                    top_n=5,
                )
            except Exception as shap_error:
                shap_result = {
                    "status": "failed",
                    "error": str(shap_error),
                }

        cloud_result = None
        try:
            aws_service = AWSService()
            cloud_result = aws_service.save_full_inference_record(
                raw_payload={
                    "features": raw_features,
                    "metadata": metadata,
                },
                prediction_result={
                    **risk_result,
                    "executive_summary": explanation.get("executive_summary", ""),
                },
                metadata=metadata,
            )
        except Exception as aws_error:
            cloud_result = {
                "status": "failed",
                "error": str(aws_error),
            }

        return {
            "anomaly": anomaly_result,
            "classification": supervised_result,
            "risk": risk_result,
            "explanation": explanation,
            "shap": shap_result,
            "cloud": cloud_result,
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/test-aws")
def test_aws():
    try:
        aws_service = AWSService()

        raw_payload = {
            "message": "AWS connectivity test"
        }

        prediction_result = {
            "risk_score": 12.5,
            "severity": "Normal",
            "final_label": "Test Event",
            "executive_summary": "This is a test record to verify S3 and DynamoDB connectivity."
        }

        metadata = {
            "Src_IP": "1.1.1.1",
            "Dst_IP": "2.2.2.2",
            "Flow_ID": "aws-test-001"
        }

        result = aws_service.save_full_inference_record(
            raw_payload=raw_payload,
            prediction_result=prediction_result,
            metadata=metadata,
        )

        return {
            "message": "AWS test successful",
            "result": result,
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/recent-events")
def get_recent_events(limit: int = 20):
    try:
        aws_service = AWSService()
        items = aws_service.get_recent_records(limit=limit)

        formatted = []
        for item in items:
            formatted.append({
                "event_id": item.get("event_id"),
                "timestamp": item.get("timestamp"),
                "source_ip": item.get("source_ip"),
                "destination_ip": item.get("destination_ip"),
                "flow_id": item.get("flow_id"),
                "risk_score": float(item.get("risk_score", 0)),
                "severity": item.get("severity"),
                "predicted_attack": item.get("predicted_attack"),
                "executive_summary": item.get("executive_summary"),
            })

        return {"events": formatted}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict-batch")
def predict_batch(data: Dict[str, Any]):
    try:
        records = data.get("records", [])

        if not records:
            raise HTTPException(status_code=400, detail="No records provided")

        results = []

        counts = {
            "normal": 0,
            "suspicious": 0,
            "critical": 0
        }

        for row in records:
            raw_features = row.get("features", {})
            metadata = row.get("metadata", {})

            isolation_features = {
                feature: raw_features.get(feature, 0.0)
                for feature in isolation_model.feature_columns
            }

            supervised_features = {
                feature: raw_features.get(feature, 0.0)
                for feature in supervised_model.feature_columns
            }

            anomaly_result = isolation_model.predict_single(isolation_features)

            supervised_result = supervised_model.predict_single(
                feature_dict=supervised_features,
                feature_order=supervised_model.feature_columns,
            )

            risk_result = risk_scorer.score(
                anomaly_result=anomaly_result,
                supervised_result=supervised_result,
            )

            severity = risk_result.get("severity", "Normal").lower()

            if severity == "normal":
                counts["normal"] += 1
            elif severity in ["suspicious", "high"]:
                counts["suspicious"] += 1
            else:
                counts["critical"] += 1

            results.append({
                "risk_score": risk_result.get("risk_score"),
                "severity": risk_result.get("severity"),
                "label": risk_result.get("final_label"),
            })

        return {
            "total": len(records),
            "counts": counts,
            "results": results
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))