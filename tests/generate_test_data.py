#!/usr/bin/env python3
"""
Generate synthetic test data for VNC exfiltration detection system.
Creates sample PCAP files and training data.
"""

import os
import time
import numpy as np
import pandas as pd
from pathlib import Path

# Create test data directory
TEST_DATA_DIR = Path(__file__).parent / "data"
TEST_DATA_DIR.mkdir(parents=True, exist_ok=True)


def create_synthetic_pcap():
    """Create synthetic PCAP files for testing."""
    try:
        from scapy.all import IP, TCP, Raw, wrpcap
    except ImportError:
        print("⚠ Scapy not installed. Run: pip install scapy")
        return False
    
    print("Generating synthetic PCAP files...")
    
    # 1. Benign VNC session
    benign_packets = []
    base_time = time.time()
    
    for i in range(50):
        # Small packets, regular intervals
        pkt = IP(src="192.168.1.10", dst="172.25.0.10") / \
              TCP(sport=45678, dport=5900) / \
              Raw(load=b"Normal VNC data " * 5)
        pkt.time = base_time + i * 0.5  # Regular 500ms intervals
        benign_packets.append(pkt)
    
    benign_file = TEST_DATA_DIR / "sample_benign.pcap"
    wrpcap(str(benign_file), benign_packets)
    print(f"✓ Created: {benign_file} ({len(benign_packets)} packets)")
    
    # 2. Exfiltration session
    exfil_packets = []
    base_time = time.time()
    
    # Large bursts, random data (high entropy)
    for burst in range(5):
        for i in range(20):
            # Large packets with random data
            random_data = np.random.bytes(1000)
            pkt = IP(src="192.168.1.50", dst="172.25.0.10") / \
                  TCP(sport=45678, dport=5900) / \
                  Raw(load=random_data)
            pkt.time = base_time + burst * 10 + i * 0.01  # Bursts
            exfil_packets.append(pkt)
    
    exfil_file = TEST_DATA_DIR / "sample_exfil.pcap"
    wrpcap(str(exfil_file), exfil_packets)
    print(f"✓ Created: {exfil_file} ({len(exfil_packets)} packets)")
    
    return True


def create_training_data():
    """Create synthetic training data CSV."""
    print("\nGenerating training data CSV...")
    
    np.random.seed(42)
    n_benign = 100
    n_exfil = 100
    
    # Benign characteristics
    benign_data = {
        'total_bytes': np.random.randint(10000, 500000, n_benign),
        'duration_seconds': np.random.uniform(10, 300, n_benign),
        'payload_entropy': np.random.uniform(3, 6, n_benign),  # Lower entropy
        'packet_rate': np.random.uniform(5, 30, n_benign),
        'avg_packet_size': np.random.uniform(100, 500, n_benign),
        'burst_count': np.random.randint(0, 3, n_benign),
        'max_burst_duration': np.random.uniform(0, 2, n_benign),
        'connection_symmetry': np.random.uniform(0.4, 0.9, n_benign),
        'off_hours_ratio': np.random.uniform(0, 0.2, n_benign),
        'avg_inter_arrival': np.random.uniform(0.1, 1, n_benign),
        'label': 0  # Benign
    }
    
    # Exfiltration characteristics
    exfil_data = {
        'total_bytes': np.random.randint(1000000, 50000000, n_exfil),
        'duration_seconds': np.random.uniform(1, 100, n_exfil),
        'payload_entropy': np.random.uniform(6.5, 8, n_exfil),  # Higher entropy
        'packet_rate': np.random.uniform(50, 200, n_exfil),
        'avg_packet_size': np.random.uniform(800, 1500, n_exfil),
        'burst_count': np.random.randint(5, 20, n_exfil),
        'max_burst_duration': np.random.uniform(3, 15, n_exfil),
        'connection_symmetry': np.random.uniform(0, 0.3, n_exfil),
        'off_hours_ratio': np.random.uniform(0.5, 1.0, n_exfil),
        'avg_inter_arrival': np.random.uniform(0.001, 0.05, n_exfil),
        'label': 1  # Exfiltration
    }
    
    # Combine and shuffle
    benign_df = pd.DataFrame(benign_data)
    exfil_df = pd.DataFrame(exfil_data)
    df = pd.concat([benign_df, exfil_df], ignore_index=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Save
    csv_file = TEST_DATA_DIR / "training_data.csv"
    df.to_csv(csv_file, index=False)
    print(f"✓ Created: {csv_file} ({len(df)} samples)")
    print(f"  - Benign: {n_benign}, Exfiltration: {n_exfil}")
    
    return True


def create_test_alerts():
    """Create sample alert JSON files."""
    print("\nGenerating test alerts...")
    
    alerts_dir = TEST_DATA_DIR / "monitor" / "alerts"
    alerts_dir.mkdir(parents=True, exist_ok=True)
    
    import json
    
    # Sample alert
    alert = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "session_id": "test_session_001",
        "source_ip": "192.168.1.50",
        "dest_ip": "172.25.0.10",
        "dest_port": 5900,
        "alert_type": "large_transfer",
        "severity": "high",
        "total_bytes": 15000000,
        "duration": 45.2,
        "description": "Large data transfer detected on VNC connection"
    }
    
    alert_file = alerts_dir / "test_alert_001.json"
    with open(alert_file, 'w') as f:
        json.dump(alert, f, indent=2)
    
    print(f"✓ Created: {alert_file}")
    
    return True


def create_minimal_feature_json():
    """Create sample feature JSON files."""
    print("\nGenerating feature JSON samples...")
    
    features_dir = TEST_DATA_DIR / "features"
    features_dir.mkdir(parents=True, exist_ok=True)
    
    import json
    
    # Sample features
    features = {
        "session_id": "test_session_001",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_bytes": 15000000,
        "duration_seconds": 45.2,
        "payload_entropy": 7.2,
        "packet_rate": 125.5,
        "burst_count": 8,
        "connection_symmetry": 0.15,
        "off_hours_ratio": 0.8,
        "label": 1  # For training
    }
    
    feature_file = features_dir / "test_features_001.json"
    with open(feature_file, 'w') as f:
        json.dump(features, f, indent=2)
    
    print(f"✓ Created: {feature_file}")
    
    return True


def main():
    """Generate all test data."""
    print("=" * 60)
    print("VNC Exfiltration Detection - Test Data Generator")
    print("=" * 60)
    
    success = True
    
    # Create PCAPs
    if not create_synthetic_pcap():
        print("⚠ PCAP generation skipped (install scapy)")
        success = False
    
    # Create training data
    create_training_data()
    
    # Create alerts
    create_test_alerts()
    
    # Create features
    create_minimal_feature_json()
    
    print("\n" + "=" * 60)
    if success:
        print("✓ Test data generation complete!")
    else:
        print("⚠ Test data generation completed with warnings")
    print(f"  Location: {TEST_DATA_DIR}")
    print("=" * 60)
    
    print("\nNext steps:")
    print("1. Run unit tests: pytest tests/ -v")
    print("2. Train model: python ml/train_model.py --data tests/data/training_data.csv")
    print("3. Test inference: python tests/test_inference.py")


if __name__ == "__main__":
    main()
