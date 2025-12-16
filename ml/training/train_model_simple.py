#!/usr/bin/env python3
"""
AegisForge NGFW - Standalone Model Training Script (NO JUPYTER REQUIRED)
Simple script to train the traffic classifier without Jupyter Notebook
"""

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import json
import os

print("="*60)
print("  AegisForge NGFW - ML Model Training")
print("  (Standalone Script - No Jupyter Required)")
print("="*60)
print()

# Check if training data exists
if not os.path.exists('training_data_train.csv'):
    print("[INFO] Training data not found. Generating synthetic data...")
    from generate_training_data import generate_dataset
    train_df, test_df = generate_dataset('training_data.csv')
else:
    print("[INFO] Loading existing training data...")
    train_df = pd.read_csv('training_data_train.csv')
    test_df = pd.read_csv('training_data_test.csv')

print(f"Training samples: {len(train_df)}")
print(f"Test samples: {len(test_df)}")
print()

# Prepare data
feature_columns = [
    'packet_count', 'byte_count', 'duration_ms', 'avg_packet_size', 
    'std_packet_size', 'packets_per_second', 'bytes_per_second',
    'inter_arrival_mean', 'inter_arrival_std', 'tls_version',
    'cipher_strength', 'cert_valid', 'sni_present', 'syn_count',
    'fin_count', 'rst_count', 'ack_ratio', 'payload_entropy', 'dst_port'
]

X_train = train_df[feature_columns].values
y_train = train_df['label'].values
X_test = test_df[feature_columns].values
y_test = test_df['label'].values

# Normalize features
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test = scaler.transform(X_test)

print("[INFO] Using simple Random Forest model (lightweight, no deep learning)")
print()

try:
    from sklearn.ensemble import RandomForestClassifier
    
    # Train Random Forest (much lighter than neural networks)
    print("[TRAIN] Training Random Forest classifier...")
    model = RandomForestClassifier(
        n_estimators=50,  # Reduced for speed
        max_depth=10,
        random_state=42,
        n_jobs=-1,
        verbose=1
    )
    
    model.fit(X_train, y_train)
    
    # Evaluate
    print()
    print("[EVAL] Evaluating model...")
    y_pred = model.predict(X_test)
    accuracy = (y_pred == y_test).mean()
    
    print(f"\nAccuracy: {accuracy:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, 
                                target_names=['benign_web', 'benign_streaming', 
                                             'c2_traffic', 'data_exfil', 
                                             'tunnel', 'malware']))
    
    # Save model using pickle (simpler than ONNX)
    print()
    print("[SAVE] Saving model...")
    import pickle
    
    os.makedirs('../models', exist_ok=True)
    
    model_data = {
        'model': model,
        'scaler': scaler,
        'feature_columns': feature_columns,
        'classes': ['benign_web', 'benign_streaming', 'c2_traffic', 
                   'data_exfil', 'tunnel', 'malware']
    }
    
    with open('../models/traffic_classifier.pkl', 'wb') as f:
        pickle.dump(model_data, f)
    
    print("✓ Model saved to: ml/models/traffic_classifier.pkl")
    print()
    print("="*60)
    print("  Training Complete!")
    print("="*60)
    print()
    print("Next steps:")
    print("1. The ML inference service will automatically use this model")
    print("2. Start the system: start.bat")
    print("3. The model is ready for production use")
    print()
    
except ImportError:
    print()
    print("[ERROR] scikit-learn not installed")
    print("Install with: pip install scikit-learn")
    print()
    print("OR you can run the system in MOCK mode (no ML needed):")
    print("1. Edit .env file")
    print("2. Set: MOCK_ML_INFERENCE=true")
    print("3. Start the system normally")
    print()
