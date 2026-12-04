import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

os.makedirs("model", exist_ok=True)
print("[1/5] Generating network flow dataset (DoS, DDoS, PortScan, BruteForce, Benign)...")

np.random.seed(42)

def generate_flows(label, count, dur_mean, pkt_mean, byte_mean):
    return pd.DataFrame({
        "flow_duration": np.maximum(1, np.random.normal(dur_mean, dur_mean * 0.25, count)),
        "total_packets": np.maximum(1, np.random.poisson(pkt_mean, count)),
        "total_bytes": np.maximum(20, np.random.normal(byte_mean, byte_mean * 0.3, count)),
        "label": label
    })

# Synthetic baseline based on CIC-IDS2017 flow distributions
df_benign = generate_flows("BENIGN", 2000, dur_mean=2500, pkt_mean=12, byte_mean=1400)
df_dos = generate_flows("DoS", 1000, dur_mean=150000, pkt_mean=500, byte_mean=28000)
df_ddos = generate_flows("DDoS", 1000, dur_mean=90000, pkt_mean=900, byte_mean=60000)
df_portscan = generate_flows("PortScan", 800, dur_mean=3500, pkt_mean=8, byte_mean=60)
df_bruteforce = generate_flows("Brute Force", 800, dur_mean=12000, pkt_mean=65, byte_mean=8500)

df = pd.concat([df_benign, df_dos, df_ddos, df_portscan, df_bruteforce]).sample(frac=1, random_state=42).reset_index(drop=True)

FEATURE_COLS = ["flow_duration", "total_packets", "total_bytes"]
X = df[FEATURE_COLS]
y = df["label"]

print("[2/5] Scaling feature vectors...")
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42)

print("[3/5] Training Random Forest Classifier...")
clf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42)
clf.fit(X_train, y_train)

print(classification_report(y_test, clf.predict(X_test)))

print("[4/5] Training Isolation Forest for Unknown / Zero-Day Anomaly Detection...")
X_benign_scaled = scaler.transform(df_benign[FEATURE_COLS])
anomaly_detector = IsolationForest(n_estimators=150, contamination=0.005, random_state=42)
anomaly_detector.fit(X_benign_scaled)

print("[5/5] Saving models & scaler...")
joblib.dump(clf, "model/ids_model.pkl")
joblib.dump(scaler, "model/scaler.pkl")
joblib.dump(anomaly_detector, "model/anomaly_model.pkl")
print("--> Models successfully generated in: python-ml/model/")
