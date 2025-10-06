#!/usr/bin/env python3
"""
Simple interactive test - demonstrates the system working
"""

import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def main():
    print("=" * 70)
    print("VNC Exfiltration Detection - Interactive Test")
    print("=" * 70)
    print()
    
    # Test 1: Feature Extraction
    print("Test 1: Feature Extraction")
    print("-" * 70)
    
    try:
        from ml.feature_extractor import VNCFeatureExtractor
        from scapy.all import IP, TCP, Raw
        import time
        
        # Create test packets
        packets = []
        base_time = time.time()
        
        print("Creating 15 synthetic VNC packets...")
        for i in range(15):
            pkt = IP(src="192.168.1.10", dst="172.25.0.10") / \
                  TCP(sport=45678, dport=5900) / \
                  Raw(load=b"Test VNC data " * 50)
            pkt.time = base_time + i * 0.1
            packets.append(pkt)
        
        # Extract features
        print("Extracting features...")
        extractor = VNCFeatureExtractor(packets=packets)
        features = extractor.extract_features()
        
        print(f"✓ SUCCESS - Extracted {len(features)} features")
        print()
        print("Sample features:")
        print(f"  📊 Total bytes: {features['total_bytes']:,}")
        print(f"  ⏱️  Duration: {features['duration_seconds']:.2f} seconds")
        print(f"  📈 Packet rate: {features['packet_rate']:.2f} packets/sec")
        print(f"  🔐 Payload entropy: {features['payload_entropy']:.2f}")
        print(f"  💥 Burst count: {features['burst_count']}")
        print(f"  ⚖️  Connection symmetry: {features['connection_symmetry']:.3f}")
        print()
        
    except Exception as e:
        print(f"✗ FAILED: {e}")
        return False
    
    # Test 2: Check if test data exists
    print("Test 2: Test Data Availability")
    print("-" * 70)
    
    test_data_dir = Path("tests/data")
    benign_pcap = test_data_dir / "sample_benign.pcap"
    exfil_pcap = test_data_dir / "sample_exfil.pcap"
    training_csv = test_data_dir / "training_data.csv"
    
    if benign_pcap.exists():
        print(f"✓ Benign PCAP exists: {benign_pcap}")
    else:
        print(f"⚠ Missing: {benign_pcap}")
        print("  Run: python3 tests/generate_test_data.py")
    
    if exfil_pcap.exists():
        print(f"✓ Exfiltration PCAP exists: {exfil_pcap}")
    else:
        print(f"⚠ Missing: {exfil_pcap}")
    
    if training_csv.exists():
        print(f"✓ Training data exists: {training_csv}")
    else:
        print(f"⚠ Missing: {training_csv}")
    
    print()
    
    # Test 3: Check if model exists
    print("Test 3: Model Availability")
    print("-" * 70)
    
    model_path = Path("ml/models/test_model.pkl")
    
    if model_path.exists():
        print(f"✓ Model exists: {model_path}")
        
        # Try to load it
        try:
            from ml.inference_engine import RealtimeInferenceEngine
            
            print("Loading model...")
            engine = RealtimeInferenceEngine(model_path=str(model_path))
            print(f"✓ Model loaded successfully!")
            
            # If we have test data, run inference
            if benign_pcap.exists():
                print()
                print("Running inference on benign sample...")
                result = engine.analyze_session(pcap_path=str(benign_pcap))
                
                pred_label = "🚨 EXFILTRATION" if result['prediction'] == 1 else "✅ BENIGN"
                print(f"  Prediction: {pred_label}")
                print(f"  Confidence: {result['confidence']:.1%}")
                print(f"  Risk Level: {result['risk_level'].upper()}")
                
            if exfil_pcap.exists():
                print()
                print("Running inference on exfiltration sample...")
                result = engine.analyze_session(pcap_path=str(exfil_pcap))
                
                pred_label = "🚨 EXFILTRATION" if result['prediction'] == 1 else "✅ BENIGN"
                print(f"  Prediction: {pred_label}")
                print(f"  Confidence: {result['confidence']:.1%}")
                print(f"  Risk Level: {result['risk_level'].upper()}")
            
        except Exception as e:
            print(f"⚠ Model load failed: {e}")
    else:
        print(f"⚠ No trained model found: {model_path}")
        print()
        print("To train a model:")
        print("  python3 ml/train_model.py --data tests/data/training_data.csv")
    
    print()
    print("=" * 70)
    print("✓ Test completed!")
    print("=" * 70)
    print()
    print("Next steps:")
    print("  • See TESTING_GUIDE.md for more testing options")
    print("  • See TEST_RESULTS.md for detailed test results")
    print("  • See README.md for full documentation")
    print()


if __name__ == "__main__":
    main()
