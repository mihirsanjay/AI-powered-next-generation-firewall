"""
AegisForge NGFW - Training Data Generator
Generates synthetic network flow data for ML model training
"""

import numpy as np
import pandas as pd
import json
from datetime import datetime, timedelta
import random

# Traffic class definitions
TRAFFIC_CLASSES = {
    'benign_web': 0,
    'benign_streaming': 1,
    'c2_traffic': 2,
    'data_exfil': 3,
    'tunnel': 4,
    'malware': 5
}

def generate_benign_web(n_samples=1000):
    """Generate benign web traffic features"""
    data = []
    for _ in range(n_samples):
        features = {
            # Statistical features
            'packet_count': np.random.randint(10, 100),
            'byte_count': np.random.randint(1000, 50000),
            'duration_ms': np.random.randint(100, 5000),
            'avg_packet_size': np.random.uniform(200, 1500),
            'std_packet_size': np.random.uniform(50, 300),
            
            # Flow features
            'packets_per_second': np.random.uniform(5, 50),
            'bytes_per_second': np.random.uniform(1000, 10000),
            'inter_arrival_mean': np.random.uniform(10, 100),
            'inter_arrival_std': np.random.uniform(5, 50),
            
            # TLS features
            'tls_version': np.random.choice([1.2, 1.3]),
            'cipher_strength': np.random.choice([128, 256]),
            'cert_valid': 1,
            'sni_present': 1,
            
            # TCP features
            'syn_count': 1,
            'fin_count': 1,
            'rst_count': 0,
            'ack_ratio': np.random.uniform(0.8, 1.0),
            
            # Entropy
            'payload_entropy': np.random.uniform(3.5, 6.0),
            
            # Port
            'dst_port': np.random.choice([80, 443, 8080]),
            
            # Label
            'label': TRAFFIC_CLASSES['benign_web']
        }
        data.append(features)
    return data

def generate_benign_streaming(n_samples=800):
    """Generate benign streaming traffic features"""
    data = []
    for _ in range(n_samples):
        features = {
            'packet_count': np.random.randint(100, 1000),
            'byte_count': np.random.randint(50000, 500000),
            'duration_ms': np.random.randint(5000, 60000),
            'avg_packet_size': np.random.uniform(800, 1400),
            'std_packet_size': np.random.uniform(100, 300),
            
            'packets_per_second': np.random.uniform(20, 100),
            'bytes_per_second': np.random.uniform(10000, 100000),
            'inter_arrival_mean': np.random.uniform(5, 30),
            'inter_arrival_std': np.random.uniform(2, 15),
            
            'tls_version': 1.3,
            'cipher_strength': 256,
            'cert_valid': 1,
            'sni_present': 1,
            
            'syn_count': 1,
            'fin_count': 1,
            'rst_count': 0,
            'ack_ratio': np.random.uniform(0.9, 1.0),
            
            'payload_entropy': np.random.uniform(6.0, 7.5),
            
            'dst_port': np.random.choice([443, 8443]),
            
            'label': TRAFFIC_CLASSES['benign_streaming']
        }
        data.append(features)
    return data

def generate_c2_traffic(n_samples=600):
    """Generate C2 (Command and Control) traffic features"""
    data = []
    for _ in range(n_samples):
        features = {
            # C2 typically has low packet counts, regular intervals
            'packet_count': np.random.randint(5, 30),
            'byte_count': np.random.randint(500, 5000),
            'duration_ms': np.random.randint(100, 2000),
            'avg_packet_size': np.random.uniform(100, 500),
            'std_packet_size': np.random.uniform(10, 100),
            
            # Very regular beaconing pattern
            'packets_per_second': np.random.uniform(1, 10),
            'bytes_per_second': np.random.uniform(500, 3000),
            'inter_arrival_mean': np.random.uniform(100, 300),
            'inter_arrival_std': np.random.uniform(1, 20),  # Low variance
            
            # Suspicious TLS
            'tls_version': np.random.choice([1.0, 1.1, 1.2]),
            'cipher_strength': np.random.choice([128, 256]),
            'cert_valid': np.random.choice([0, 1]),
            'sni_present': np.random.choice([0, 1]),
            
            'syn_count': np.random.randint(1, 3),
            'fin_count': np.random.randint(0, 2),
            'rst_count': np.random.randint(0, 2),
            'ack_ratio': np.random.uniform(0.5, 0.9),
            
            # Low entropy (encrypted C2 commands)
            'payload_entropy': np.random.uniform(2.0, 5.0),
            
            # Non-standard or common ports
            'dst_port': np.random.choice([80, 443, 8080, 8443, 4444, 5555]),
            
            'label': TRAFFIC_CLASSES['c2_traffic']
        }
        data.append(features)
    return data

def generate_data_exfil(n_samples=500):
    """Generate data exfiltration traffic features"""
    data = []
    for _ in range(n_samples):
        features = {
            # High volume upload
            'packet_count': np.random.randint(100, 500),
            'byte_count': np.random.randint(100000, 1000000),
            'duration_ms': np.random.randint(1000, 10000),
            'avg_packet_size': np.random.uniform(1000, 1500),
            'std_packet_size': np.random.uniform(100, 400),
            
            # Sustained high upload rate
            'packets_per_second': np.random.uniform(30, 100),
            'bytes_per_second': np.random.uniform(50000, 200000),
            'inter_arrival_mean': np.random.uniform(5, 20),
            'inter_arrival_std': np.random.uniform(3, 15),
            
            # May or may not use encryption
            'tls_version': np.random.choice([0, 1.2, 1.3]),
            'cipher_strength': np.random.choice([0, 128, 256]),
            'cert_valid': np.random.choice([0, 1]),
            'sni_present': np.random.choice([0, 1]),
            
            'syn_count': 1,
            'fin_count': np.random.randint(0, 1),
            'rst_count': 0,
            'ack_ratio': np.random.uniform(0.7, 1.0),
            
            # High entropy (compressed/encrypted data)
            'payload_entropy': np.random.uniform(6.5, 8.0),
            
            # Various protocols
            'dst_port': np.random.choice([21, 22, 80, 443, 3389, 445]),
            
            'label': TRAFFIC_CLASSES['data_exfil']
        }
        data.append(features)
    return data

def generate_tunnel(n_samples=400):
    """Generate tunneling traffic features"""
    data = []
    for _ in range(n_samples):
        features = {
            # Tunnels often have encapsulation overhead
            'packet_count': np.random.randint(50, 300),
            'byte_count': np.random.randint(10000, 100000),
            'duration_ms': np.random.randint(500, 20000),
            'avg_packet_size': np.random.uniform(600, 1200),
            'std_packet_size': np.random.uniform(200, 500),
            
            'packets_per_second': np.random.uniform(10, 50),
            'bytes_per_second': np.random.uniform(5000, 50000),
            'inter_arrival_mean': np.random.uniform(10, 100),
            'inter_arrival_std': np.random.uniform(5, 50),
            
            # May use TLS over tunnel
            'tls_version': np.random.choice([0, 1.2, 1.3]),
            'cipher_strength': np.random.choice([0, 128, 256]),
            'cert_valid': np.random.choice([0, 1]),
            'sni_present': np.random.choice([0, 1]),
            
            'syn_count': np.random.randint(1, 5),
            'fin_count': np.random.randint(1, 3),
            'rst_count': np.random.randint(0, 2),
            'ack_ratio': np.random.uniform(0.6, 0.9),
            
            # Medium to high entropy
            'payload_entropy': np.random.uniform(5.0, 7.5),
            
            # Tunneling protocols
            'dst_port': np.random.choice([22, 1194, 500, 4500, 8888, 3128]),
            
            'label': TRAFFIC_CLASSES['tunnel']
        }
        data.append(features)
    return data

def generate_malware(n_samples=700):
    """Generate malware traffic features"""
    data = []
    for _ in range(n_samples):
        features = {
            # Scanning or spreading behavior
            'packet_count': np.random.randint(5, 100),
            'byte_count': np.random.randint(500, 10000),
            'duration_ms': np.random.randint(50, 5000),
            'avg_packet_size': np.random.uniform(100, 800),
            'std_packet_size': np.random.uniform(50, 300),
            
            'packets_per_second': np.random.uniform(5, 50),
            'bytes_per_second': np.random.uniform(1000, 20000),
            'inter_arrival_mean': np.random.uniform(5, 150),
            'inter_arrival_std': np.random.uniform(5, 100),
            
            # Often no TLS or old versions
            'tls_version': np.random.choice([0, 1.0, 1.1]),
            'cipher_strength': np.random.choice([0, 128]),
            'cert_valid': 0,
            'sni_present': 0,
            
            # Suspicious TCP behavior
            'syn_count': np.random.randint(1, 10),
            'fin_count': np.random.randint(0, 5),
            'rst_count': np.random.randint(1, 10),
            'ack_ratio': np.random.uniform(0.3, 0.8),
            
            # Variable entropy
            'payload_entropy': np.random.uniform(1.5, 7.0),
            
            # Various ports (scanning)
            'dst_port': np.random.choice([80, 443, 445, 3389, 1433, 3306, 22, 23, 21]),
            
            'label': TRAFFIC_CLASSES['malware']
        }
        data.append(features)
    return data

def generate_dataset(output_file='training_data.csv', test_split=0.2):
    """Generate complete training dataset"""
    print("Generating training data...")
    
    # Generate samples for each class
    print("Generating benign web traffic...")
    data = generate_benign_web(1000)
    
    print("Generating benign streaming traffic...")
    data.extend(generate_benign_streaming(800))
    
    print("Generating C2 traffic...")
    data.extend(generate_c2_traffic(600))
    
    print("Generating data exfiltration traffic...")
    data.extend(generate_data_exfil(500))
    
    print("Generating tunneling traffic...")
    data.extend(generate_tunnel(400))
    
    print("Generating malware traffic...")
    data.extend(generate_malware(700))
    
    # Convert to DataFrame
    df = pd.DataFrame(data)
    
    # Shuffle the data
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Split into train and test
    split_idx = int(len(df) * (1 - test_split))
    train_df = df[:split_idx]
    test_df = df[split_idx:]
    
    # Save datasets
    train_file = output_file.replace('.csv', '_train.csv')
    test_file = output_file.replace('.csv', '_test.csv')
    
    train_df.to_csv(train_file, index=False)
    test_df.to_csv(test_file, index=False)
    
    print(f"\nDataset generated successfully!")
    print(f"Total samples: {len(df)}")
    print(f"Training samples: {len(train_df)}")
    print(f"Test samples: {len(test_df)}")
    print(f"\nClass distribution:")
    print(df['label'].value_counts().sort_index())
    print(f"\nFiles saved:")
    print(f"  - {train_file}")
    print(f"  - {test_file}")
    
    return train_df, test_df

if __name__ == "__main__":
    # Generate dataset
    train_df, test_df = generate_dataset('training_data.csv')
    
    # Print feature statistics
    print("\nFeature statistics (training set):")
    print(train_df.describe())
