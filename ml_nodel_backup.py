from sklearn.ensemble import IsolationForest
import numpy as np

x = np.array([[5], [10], [15], [20], [150], [200]])
model = IsolationForest(contamination=0.2)
model.fit(x)

def detect_anomaly(packet_rate):
 result = model.predict([[packet_rate]])
 return result[0] == -1

