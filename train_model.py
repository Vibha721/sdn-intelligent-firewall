import os
import pandas as pd
import joblib
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    ConfusionMatrixDisplay
)

# -----------------------------
# 1. Load all CSV files
# -----------------------------
dataset_folder = "dataset"
csv_files = sorted([
    os.path.join(dataset_folder, f)
    for f in os.listdir(dataset_folder)
    if f.endswith(".csv")
])

print("Files being loaded:")
for f in csv_files:
    print(" -", f)

df_list = []
for file in csv_files:
    temp = pd.read_csv(file, low_memory=False)
    temp.columns = temp.columns.str.strip()
    if "Label" in temp.columns:
        df_list.append(temp)

df = pd.concat(df_list, ignore_index=True)

print("\nOriginal label distribution:\n")
print(df["Label"].value_counts())

# -----------------------------
# 2. Simplify labels
# -----------------------------
def simplify_label(label):
    label = str(label).strip()

    if label == "BENIGN":
        return "BENIGN"
    elif "DoS" in label or "DDoS" in label or "Heartbleed" in label:
        return "DoS/DDoS"
    elif "PortScan" in label:
        return "PortScan"
    elif "Patator" in label:
        return "BruteForce"
    elif "Web Attack" in label:
        return "WebAttack"
    elif "Bot" in label:
        return "Bot"
    elif "Infiltration" in label or "Infilteration" in label:
        return "Infiltration"
    else:
        return "OtherAttack"

df["Label"] = df["Label"].apply(simplify_label)

print("\nSimplified label distribution:\n")
print(df["Label"].value_counts())

# -----------------------------
# 3. Remove tiny/noisy class
# -----------------------------
df = df[df["Label"] != "Infiltration"]

print("\nAfter removing tiny class:\n")
print(df["Label"].value_counts())

# -----------------------------
# 4. Strong balancing
# -----------------------------
balanced_df = []

for label in df["Label"].unique():
    temp = df[df["Label"] == label]

    if len(temp) > 50000:
        temp = temp.sample(n=50000, random_state=42)

    balanced_df.append(temp)

df = pd.concat(balanced_df, ignore_index=True)

print("\nBalanced label distribution:\n")
print(df["Label"].value_counts())

# -----------------------------
# 5. Select useful features
# -----------------------------
features = [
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

features = [f for f in features if f in df.columns]

print("\nFeatures used:\n")
print(features)

X = df[features]
y = df["Label"]

# -----------------------------
# 6. Clean invalid values
# -----------------------------
X = X.replace([float("inf"), -float("inf")], 0)
X = X.fillna(0)

# -----------------------------
# 7. Split dataset
# -----------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# -----------------------------
# 8. Train model
# -----------------------------
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=25,
    min_samples_split=5,
    min_samples_leaf=2,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

model.fit(X_train, y_train)

# -----------------------------
# 9. Predict
# -----------------------------
y_pred = model.predict(X_test)

# -----------------------------
# 10. Accuracy
# -----------------------------
accuracy = accuracy_score(y_test, y_pred)
print("\n==============================")
print("MODEL ACCURACY:", accuracy)
print("==============================\n")

# -----------------------------
# 11. Classification report
# -----------------------------
report = classification_report(y_test, y_pred)
print("Classification Report:\n")
print(report)

# -----------------------------
# 12. Confusion matrix
# -----------------------------
labels = sorted(y.unique())
cm = confusion_matrix(y_test, y_pred, labels=labels)

print("\nConfusion Matrix:\n")
print(cm)

# -----------------------------
# 13. Save model
# -----------------------------
joblib.dump(model, "traffic_model.joblib")
print("\nModel saved as traffic_model.joblib")

# -----------------------------
# 14. Save classification report
# -----------------------------
with open("classification_report.txt", "w") as f:
    f.write("MODEL ACCURACY: " + str(accuracy) + "\n\n")
    f.write(report)

print("\nClassification report saved as classification_report.txt")

# -----------------------------
# 15. Save confusion matrix image
# -----------------------------
disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=labels)
disp.plot(cmap="Blues", xticks_rotation=45)
plt.title("Confusion Matrix")
plt.tight_layout()
plt.savefig("confusion_matrix.png", dpi=300)
print("\nConfusion matrix saved as confusion_matrix.png")

# -----------------------------
# 16. Feature importance
# -----------------------------
importances = model.feature_importances_

feature_importance_df = pd.DataFrame({
    "Feature": features,
    "Importance": importances
}).sort_values(by="Importance", ascending=False)

print("\nFeature Importance:\n")
print(feature_importance_df)

feature_importance_df.to_csv("feature_importance.csv", index=False)

plt.figure(figsize=(10, 6))
plt.bar(feature_importance_df["Feature"], feature_importance_df["Importance"])
plt.xticks(rotation=45, ha="right")
plt.title("Feature Importance")
plt.tight_layout()
plt.savefig("feature_importance.png", dpi=300)
print("\nFeature importance graph saved as feature_importance.png")
