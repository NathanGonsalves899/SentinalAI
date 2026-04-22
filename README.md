# Cloud AI Threat Detection

A full-stack network intrusion detection system that uses machine learning to classify and risk-score network traffic in real time. The backend combines an **Isolation Forest** (unsupervised anomaly detection) with a **Random Forest** classifier (supervised attack labeling), produces a composite risk score per flow, generates model-faithful SHAP explanations, and persists every inference to AWS S3 and DynamoDB. The React frontend provides a live security operations dashboard with charts, event logs, and CSV batch analysis.

---

## Model Performance

Trained and evaluated on the CIC-IDS2017 dataset — 1,728,352 real network flows across 13 attack classes.

| Metric | Score |
|---|---|
| Overall Accuracy | 99.82% |
| Balanced Accuracy | 96.01% |
| Weighted F1-Score | 99.82% |
| Weighted Precision | 99.82% |
| Test Samples | 345,628 |
| Training Samples | 1,382,508 |

10 out of 13 classes achieved 100% recall. The weakest class is Web Attack - XSS Attempted (73%), which shares traffic characteristics with Brute Force Attempted at the HTTP layer.

---

## Architecture

```
React Dashboard  (Vite · TailwindCSS · Recharts · port 5173)
        ↓  HTTP REST
FastAPI Backend  (uvicorn · port 8000)
  /predict · /predict-batch · /load-models · /recent-events
        ↓  Dual-Model ML Pipeline
Isolation Forest  +  Random Forest  →  Risk Scorer  →  SHAP Explainer
        ↓  boto3
AWS S3  (raw payloads)  +  AWS DynamoDB  (event metadata)
```

---

## Features

- **Dual-model inference** — Isolation Forest anomaly score combined with Random Forest attack classification
- **Composite risk scoring** — weighted formula producing a 0–100 risk score with Normal / Suspicious / Critical severity
- **SHAP explainability** — model-faithful per-prediction feature attribution using `shap.TreeExplainer`
- **Analyst explanations** — plain-language executive summaries, technical findings, and recommended actions per prediction
- **Batch prediction** — upload a CSV and analyze hundreds of flows at once via in-browser PapaParse
- **Live event log** — real-time feed from AWS DynamoDB
- **AWS cloud persistence** — every prediction saved to S3 (raw JSON) and DynamoDB (event metadata)
- **Graceful degradation** — cloud failures never interrupt prediction delivery

---

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | React 19, Vite, TailwindCSS, Recharts, Framer Motion, PapaParse |
| Backend | Python 3.11+, FastAPI, uvicorn |
| ML Models | scikit-learn IsolationForest + RandomForestClassifier |
| Explainability | shap (TreeExplainer) |
| Cloud | AWS S3, AWS DynamoDB, boto3 |
| Dataset | CIC-IDS2017 (Canadian Institute for Cybersecurity) |

---

## Prerequisites

- Python 3.11+
- Node.js 18+ and npm
- AWS account with S3 bucket and DynamoDB table
- CIC-IDS2017 CSVs in `data/raw/` if retraining models

---

## Project Structure

```
cloud-ai-threat-detection/
├── app/
│   ├── main.py                                    # FastAPI app, routes, CORS
│   └── services/
│       ├── aws_service.py                         # S3 + DynamoDB integration
│       ├── data_preprocessing.py                  # CSV loading and cleaning
│       ├── explanation_service.py                 # Analyst report generation
│       ├── feature_engineering.py                 # Feature selection pipeline
│       ├── isolationforest_unsupervised_model.py
│       ├── randomforest_supervised_model.py
│       ├── risk_anomaly.py                        # Risk scoring + severity
│       └── shap_explainer_service.py              # SHAP feature attribution
├── trained_models/                                # Saved .pkl files (git-ignored)
├── data/raw/                                      # CIC-IDS2017 CSVs (git-ignored)
├── outputs/                                       # Confusion matrix output
├── frontend/
│   ├── src/App.jsx                                # Main dashboard
│   ├── public/sample_data.csv                     # Demo network flows
│   └── package.json
├── train_pipeline.py
├── generate_confusion_matrix.py
├── populate_demo_data.py
└── .env.example
```

---

## Environment Variables

Create a `.env` file in the project root:

```env
AWS_ACCESS_KEY_ID=your_access_key
AWS_SECRET_ACCESS_KEY=your_secret_key
AWS_REGION=us-east-1
S3_BUCKET_NAME=your-s3-bucket-name
DYNAMODB_TABLE_NAME=your-dynamodb-table-name
```

---

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/cloud-ai-threat-detection.git
cd cloud-ai-threat-detection
```

### 2. Backend setup

```bash
python -m venv venv
source venv/bin/activate        # macOS/Linux
# venv\Scripts\activate         # Windows

pip install fastapi uvicorn scikit-learn pandas boto3 python-dotenv loguru joblib shap matplotlib
```

### 3. Configure environment

```bash
cp .env.example .env
# Fill in your AWS credentials
```

### 4. Train the models

> Skip if pre-trained `.pkl` files are already provided.

Place CIC-IDS2017 CSVs into `data/raw/` then run:

```bash
python train_pipeline.py
```

Training takes approximately 6-7 minutes on a standard machine.

### 5. Generate the confusion matrix (optional)

```bash
python generate_confusion_matrix.py
# Saves to outputs/confusion_matrix.png
```

### 6. Start the API server

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### 7. Load models into memory

```bash
# Windows PowerShell
Invoke-WebRequest -Uri "http://127.0.0.1:8000/load-models" -Method POST

# macOS/Linux
curl -X POST http://127.0.0.1:8000/load-models
```

This loads all four `.pkl` files and initialises the SHAP TreeExplainer. Expect 30-60 seconds for the SHAP step.

### 8. Start the frontend

```bash
cd frontend
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173).

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Health check |
| `POST` | `/load-models` | Load .pkl files and initialise SHAP explainer |
| `POST` | `/predict` | Single-flow inference with SHAP output |
| `POST` | `/predict-batch` | Batch inference, returns aggregate severity counts |
| `GET` | `/recent-events?limit=N` | Fetch latest N events from DynamoDB |
| `GET` | `/test-aws` | Test S3 and DynamoDB connectivity |

### Sample /predict response

```json
{
  "anomaly":        { "anomaly_score": 0.213, "is_anomaly": true },
  "classification": { "predicted_label": "Port Scanning", "confidence": 0.91 },
  "risk":           { "risk_score": 68.4, "severity": "Suspicious" },
  "explanation":    { "executive_summary": "...", "recommended_actions": ["..."] },
  "shap": {
    "predicted_class": "Port Scanning",
    "top_features": [
      { "feature": "Flow_Duration",  "shap_value": 0.2341, "direction": "increases" },
      { "feature": "SYN_Flag_Count", "shap_value": 0.1872, "direction": "increases" }
    ],
    "explanation_text": "The prediction 'Port Scanning' was most strongly driven by Flow Duration..."
  },
  "cloud": { "event_id": "evt-xxxx", "status": "saved" }
}
```

---

## Demo Data

Send representative samples (BENIGN, BRUTE_FORCE, PORT_SCAN, DOS) to the running API:

```bash
python populate_demo_data.py
```

The frontend also includes `frontend/public/sample_data.csv` for browser-based CSV upload testing.

---

## AWS IAM Permissions Required

- `s3:PutObject` on your S3 bucket
- `dynamodb:PutItem` on your DynamoDB table
- `dynamodb:Scan` on your DynamoDB table

---

## Dataset

This project uses the [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) dataset published by the Canadian Institute for Cybersecurity. The dataset is not included in this repository due to size. Download it directly from the UNB website and place the Tuesday, Wednesday, Thursday, and Friday CSV files in `data/raw/`.
