import time
import requests
import pandas as pd

API_URL = "http://127.0.0.1:8000/predict"

FILE_PATHS = [
    "data/raw/Tuesday.csv",
    "data/raw/Wednesday.csv",
    "data/raw/Thursday.csv",
    "data/raw/Friday.csv",
]


def load_all_data() -> pd.DataFrame:
    dfs = []
    for path in FILE_PATHS:
        df = pd.read_csv(path, low_memory=False, encoding="latin1", on_bad_lines="skip")
        df.columns = (
            df.columns.str.strip()
            .str.replace(" ", "_", regex=False)
            .str.replace("/", "_per_", regex=False)
            .str.replace("-", "_", regex=False)
        )
        dfs.append(df)

    merged = pd.concat(dfs, ignore_index=True)
    return merged


def get_group_name(label: str) -> str | None:
    label = str(label).strip().lower()

    if label == "benign":
        return "BENIGN"

    if "patator" in label or "brute" in label:
        return "BRUTE_FORCE"

    if "portscan" in label or "port scan" in label:
        return "PORT_SCAN"

    if "dos" in label or "ddos" in label:
        return "DOS"

    return None


def build_payload(row: pd.Series, index: int) -> dict:
    row_dict = row.to_dict()

    metadata = {
        "Src_IP": str(row_dict.get("Src_IP", "unknown")),
        "Dst_IP": str(row_dict.get("Dst_IP", "unknown")),
        "Flow_ID": str(row_dict.get("Flow_ID", f"flow-{index}")),
        "Timestamp": str(row_dict.get("Timestamp", "unknown")),
        "Protocol": str(row_dict.get("Protocol", "unknown")),
        "Src_Port": str(row_dict.get("Src_Port", "unknown")),
        "Dst_Port": str(row_dict.get("Dst_Port", "unknown")),
    }

    remove_cols = {
        "Label",
        "Src_IP",
        "Dst_IP",
        "Flow_ID",
        "Timestamp",
    }

    features = {}
    for key, value in row_dict.items():
        if key in remove_cols:
            continue

        if pd.isna(value):
            features[key] = 0.0
        elif isinstance(value, (int, float)):
            features[key] = float(value)
        else:
            try:
                features[key] = float(value)
            except (ValueError, TypeError):
                features[key] = 0.0

    return {
        "features": features,
        "metadata": metadata,
    }


def send_sample(payload: dict, actual_group: str, actual_label: str, index: int) -> None:
    try:
        response = requests.post(API_URL, json=payload, timeout=60)

        print(f"\n=== SAMPLE {index} ===")
        print("Actual Group:", actual_group)
        print("Actual Label:", actual_label)

        if response.status_code != 200:
            print("Request failed:", response.status_code)
            print(response.text)
            return

        result = response.json()

        print("Predicted Label:", result["classification"]["predicted_label"])
        print("Severity:", result["risk"]["severity"])
        print("Risk Score:", result["risk"]["risk_score"])
        print("Cloud Event ID:", result["cloud"]["event_id"])
        print("Saved S3 Key:", result["cloud"]["s3_key"])

    except Exception as e:
        print(f"Error sending sample {index}: {e}")


def main() -> None:
    print("Loading CSV files...")
    df = load_all_data()

    if "Label" not in df.columns:
        raise ValueError("Label column not found.")

    print("Grouping labels...")
    df["Demo_Group"] = df["Label"].apply(get_group_name)

    target_groups = ["BENIGN", "BRUTE_FORCE", "PORT_SCAN", "DOS"]
    sampled_rows = []

    for group in target_groups:
        group_df = df[df["Demo_Group"] == group]

        if group_df.empty:
            print(f"Warning: No rows found for group {group}")
            continue

        # pick 4 real rows from each group
        sample_n = min(4, len(group_df))
        sampled = group_df.sample(n=sample_n, random_state=42)

        for idx, row in sampled.iterrows():
            sampled_rows.append((group, row["Label"], idx, row))

    print(f"Prepared {len(sampled_rows)} samples.")

    counter = 1
    for group, actual_label, idx, row in sampled_rows:
        payload = build_payload(row, idx)
        send_sample(payload, group, actual_label, counter)
        counter += 1
        time.sleep(1)

if __name__ == "__main__":
    main()