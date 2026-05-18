import pandas as pd
import numpy as np
import joblib
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from feature_extractor import extract_features
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (classification_report, confusion_matrix,
                              accuracy_score, roc_auc_score)
from sklearn.preprocessing import StandardScaler

# ── 1. Load dataset ──────────────────────────────────────────────
print("[1/5] Loading dataset...")
df = pd.read_csv('/home/mpc/sqli-detection/data/Modified_SQL_Dataset.csv')
print(f"      Tổng: {len(df)} samples | SQLi: {df['Label'].sum()} | Normal: {(df['Label']==0).sum()}")

# ── 2. Trích xuất features ───────────────────────────────────────
print("[2/5] Extracting features...")
features = df['Query'].apply(extract_features)
X = pd.DataFrame(features.tolist())
y = df['Label']
print(f"      Feature shape: {X.shape}")
print(f"      Features: {list(X.columns)}")

# ── 3. Train/Test split ──────────────────────────────────────────
print("[3/5] Splitting data (80% train / 20% test)...")
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"      Train: {len(X_train)} | Test: {len(X_test)}")

# ── 4. Train models ──────────────────────────────────────────────
print("[4/5] Training models...")

# --- Random Forest ---
rf_model = RandomForestClassifier(
    n_estimators=100,
    max_depth=15,
    random_state=42,
    n_jobs=-1
)
rf_model.fit(X_train, y_train)
rf_pred = rf_model.predict(X_test)
rf_proba = rf_model.predict_proba(X_test)[:, 1]

# --- Logistic Regression ---
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled  = scaler.transform(X_test)

lr_model = LogisticRegression(max_iter=1000, random_state=42)
lr_model.fit(X_train_scaled, y_train)
lr_pred  = lr_model.predict(X_test_scaled)
lr_proba = lr_model.predict_proba(X_test_scaled)[:, 1]

# ── 5. Đánh giá ──────────────────────────────────────────────────
print("[5/5] Evaluating...\n")

for name, pred, proba in [
    ("Random Forest",        rf_pred, rf_proba),
    ("Logistic Regression",  lr_pred, lr_proba),
]:
    print(f"{'='*50}")
    print(f"  MODEL: {name}")
    print(f"{'='*50}")
    print(f"  Accuracy : {accuracy_score(y_test, pred):.4f}")
    print(f"  ROC-AUC  : {roc_auc_score(y_test, proba):.4f}")
    print()
    print(classification_report(y_test, pred,
          target_names=['Normal', 'SQLi']))
    print("Confusion Matrix:")
    cm = confusion_matrix(y_test, pred)
    print(f"  TN={cm[0][0]}  FP={cm[0][1]}")
    print(f"  FN={cm[1][0]}  TP={cm[1][1]}")
    print()

# ── 6. Lưu model tốt nhất (Random Forest) ───────────────────────
print("Saving Random Forest model...")
joblib.dump(rf_model, '/home/mpc/sqli-detection/model/rf_model.pkl')
joblib.dump(scaler,   '/home/mpc/sqli-detection/model/scaler.pkl')
print("[OK] Model saved: ~/sqli-detection/model/rf_model.pkl")

# ── 7. Feature importance ────────────────────────────────────────
print("\n=== FEATURE IMPORTANCE (Random Forest) ===")
importance = pd.DataFrame({
    'feature'   : X.columns,
    'importance': rf_model.feature_importances_
}).sort_values('importance', ascending=False)

for _, row in importance.iterrows():
    bar = '█' * int(row['importance'] * 100)
    print(f"  {row['feature']:<22} {row['importance']:.4f}  {bar}")
