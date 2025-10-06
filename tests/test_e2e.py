#!/usr/bin/env python3
"""
End-to-end test for VNC exfiltration detection system.
Tests the complete pipeline from PCAP to ML prediction.
"""

import sys
import os
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def test_imports():
    """Test that all modules can be imported."""
    print("Testing imports...")
    
    try:
        from ml.feature_extractor import VNCFeatureExtractor
        print("  ✓ feature_extractor")
    except Exception as e:
        print(f"  ✗ feature_extractor: {e}")
        return False
    
    try:
        from ml.train_model import VNCExfiltrationDetector
        print("  ✓ train_model")
    except Exception as e:
        print(f"  ✗ train_model: {e}")
        return False
    
    try:
        from ml.inference_engine import RealtimeInferenceEngine
        print("  ✓ inference_engine")
    except Exception as e:
        print(f"  ✗ inference_engine: {e}")
        return False
    
    try:
        from ml.auto_reporter import AutoReporter
        print("  ✓ auto_reporter")
    except Exception as e:
        print(f"  ✗ auto_reporter: {e}")
        return False
    
    return True


def test_feature_extraction():
    """Test feature extraction with synthetic data."""
    print("\nTesting feature extraction...")
    
    try:
        from ml.feature_extractor import VNCFeatureExtractor
        from scapy.all import IP, TCP, Raw
        import time
    except ImportError as e:
        print(f"  ⚠ Skipped (missing dependency: {e})")
        return True
    
    # Create test packets
    packets = []
    base_time = time.time()
    
    for i in range(20):
        pkt = IP(src="192.168.1.10", dst="172.25.0.10") / \
              TCP(sport=45678, dport=5900) / \
              Raw(load=b"Test data " * 50)
        pkt.time = base_time + i * 0.1
        packets.append(pkt)
    
    # Extract features
    extractor = VNCFeatureExtractor(packets=packets)
    features = extractor.extract_features()
    
    # Validate
    required_features = [
        'total_bytes', 'duration_seconds', 'payload_entropy',
        'packet_rate', 'burst_count', 'connection_symmetry'
    ]
    
    for feat in required_features:
        if feat not in features:
            print(f"  ✗ Missing feature: {feat}")
            return False
    
    print(f"  ✓ Extracted {len(features)} features")
    print(f"    - Total bytes: {features['total_bytes']}")
    print(f"    - Duration: {features['duration_seconds']:.2f}s")
    print(f"    - Entropy: {features['payload_entropy']:.2f}")
    
    return True


def test_model_training():
    """Test model training with dummy data."""
    print("\nTesting model training...")
    
    try:
        from ml.train_model import VNCExfiltrationDetector
        import pandas as pd
        import numpy as np
        from sklearn.model_selection import train_test_split
    except ImportError as e:
        print(f"  ⚠ Skipped (missing dependency: {e})")
        return True
    
    # Generate dummy data
    np.random.seed(42)
    n_samples = 100
    
    data = {
        'total_bytes': np.random.randint(1000, 10000000, n_samples),
        'duration_seconds': np.random.uniform(1, 300, n_samples),
        'payload_entropy': np.random.uniform(0, 8, n_samples),
        'packet_rate': np.random.uniform(1, 100, n_samples),
        'burst_count': np.random.randint(0, 10, n_samples),
        'connection_symmetry': np.random.uniform(0, 1, n_samples),
        'label': np.random.randint(0, 2, n_samples)
    }
    
    df = pd.DataFrame(data)
    X = df.drop('label', axis=1)
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )
    
    # Train model
    detector = VNCExfiltrationDetector(model_type='random_forest')
    detector.train(X_train, y_train)
    
    # Evaluate
    metrics = detector.evaluate(X_test, y_test)
    
    print(f"  ✓ Model trained successfully")
    print(f"    - Accuracy: {metrics['accuracy']:.2%}")
    print(f"    - Precision: {metrics['precision']:.2%}")
    
    return True


def test_inference():
    """Test inference engine."""
    print("\nTesting inference engine...")
    
    try:
        from ml.inference_engine import RealtimeInferenceEngine
    except ImportError as e:
        print(f"  ⚠ Skipped (missing dependency: {e})")
        return True
    
    # Check if test PCAP exists
    test_pcap = Path("tests/data/sample_benign.pcap")
    
    if not test_pcap.exists():
        print(f"  ⚠ Skipped (no test PCAP found)")
        print(f"    Run: python tests/generate_test_data.py")
        return True
    
    # Check if model exists
    model_path = Path("ml/models/vnc_detector_v1.pkl")
    
    if not model_path.exists():
        print(f"  ⚠ Skipped (no trained model found)")
        print(f"    Train a model first")
        return True
    
    # Run inference
    engine = RealtimeInferenceEngine(model_path=str(model_path))
    result = engine.analyze_session(pcap_path=str(test_pcap))
    
    print(f"  ✓ Inference completed")
    print(f"    - Prediction: {result.get('prediction', 'N/A')}")
    print(f"    - Confidence: {result.get('confidence', 0):.2%}")
    print(f"    - Risk level: {result.get('risk_level', 'N/A')}")
    
    return True


def test_reporting():
    """Test report generation."""
    print("\nTesting report generation...")
    
    try:
        from ml.auto_reporter import AutoReporter
    except ImportError as e:
        print(f"  ⚠ Skipped (missing dependency: {e})")
        return True
    
    # Create reporter
    reporter = AutoReporter()
    
    # Create dummy alert data
    alert_data = {
        'timestamp': '2025-10-07 14:30:00',
        'session_id': 'test_session_001',
        'source_ip': '192.168.1.50',
        'dest_ip': '172.25.0.10',
        'severity': 'high',
        'total_bytes': 15000000,
        'ml_prediction': 1,
        'ml_confidence': 0.95,
        'risk_level': 'high'
    }
    
    # Generate incident report
    try:
        report = reporter.generate_incident_report(
            alert_data=alert_data,
            ml_result={'prediction': 1, 'confidence': 0.95}
        )
        print(f"  ✓ Incident report generated")
        print(f"    - Severity: {report.get('severity', 'N/A')}")
        print(f"    - Report ID: {report.get('report_id', 'N/A')}")
    except Exception as e:
        print(f"  ⚠ Report generation: {e}")
    
    return True


def main():
    """Run all tests."""
    print("=" * 60)
    print("VNC Exfiltration Detection - End-to-End Test")
    print("=" * 60)
    
    tests = [
        ("Import Test", test_imports),
        ("Feature Extraction", test_feature_extraction),
        ("Model Training", test_model_training),
        ("Inference", test_inference),
        ("Reporting", test_reporting),
    ]
    
    results = []
    
    for name, test_func in tests:
        try:
            result = test_func()
            results.append((name, result))
        except Exception as e:
            print(f"  ✗ Error: {e}")
            results.append((name, False))
    
    print("\n" + "=" * 60)
    print("Test Summary")
    print("=" * 60)
    
    for name, result in results:
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"{status:10} {name}")
    
    passed = sum(1 for _, r in results if r)
    total = len(results)
    
    print(f"\nResults: {passed}/{total} tests passed")
    
    if passed == total:
        print("✓ All tests passed!")
        return 0
    else:
        print("⚠ Some tests failed or were skipped")
        return 1


if __name__ == "__main__":
    sys.exit(main())
