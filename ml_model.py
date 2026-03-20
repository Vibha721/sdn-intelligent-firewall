import joblib
import pandas as pd

model = joblib.load("traffic_model.joblib")

columns = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean"
]

def predict_attack(features):
    df = pd.DataFrame([features], columns=columns)
    prediction = model.predict(df)
    return prediction[0]
