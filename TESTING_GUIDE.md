# Testing Guide
## VNC Exfiltration Detection System

### Quick Test Options

## Option 1: Quick Unit Tests (Fastest)

Test individual components without requiring PCAP files.

```bash
# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_feature_extraction.py -v

# Run with output
pytest tests/ -v -s
```

## Option 2: Test with Sample Data

Create synthetic test data and test the pipeline.

```bash
# Run the test generator script
python tests/generate_test_data.py

# This will create:
# - tests/data/sample_benign.pcap
# - tests/data/sample_exfil.pcap
```

## Option 3: End-to-End Test

Test the complete pipeline.

```bash
# Run the full system test
python tests/test_e2e.py
```

---

## Detailed Testing Instructions

### 1. Test Feature Extraction

```bash
# Create a simple test
python << 'EOF'
from ml.feature_extractor import VNCFeatureExtractor
from scapy.all import IP, TCP, Raw
import time

# Create synthetic packets
packets = []
for i in range(10):
    pkt = IP(src="192.168.1.10", dst="172.25.0.10") / \
          TCP(sport=45678, dport=5900) / \
          Raw(load=b"X" * 100)
    pkt.time = time.time() + i * 0.1
    packets.append(pkt)

# Extract features
extractor = VNCFeatureExtractor(packets=packets)
features = extractor.extract_features()

print(f"✓ Extracted {len(features)} features")
print(f"  - Total bytes: {features['total_bytes']}")
print(f"  - Duration: {features['duration_seconds']:.2f}s")
print(f"  - Entropy: {features['payload_entropy']:.2f}")
EOF
```

### 2. Test with Real PCAP (if available)

```bash
# If you have a PCAP file
python ml/feature_extractor.py /path/to/your/session.pcap
```

### 3. Test Model Training (with dummy data)

```bash
# Create dummy training data
python << 'EOF'
import pandas as pd
import numpy as np

# Generate synthetic training data
np.random.seed(42)
n_samples = 100

# Create features
data = {
    'total_bytes': np.random.randint(1000, 10000000, n_samples),
    'duration_seconds': np.random.uniform(1, 300, n_samples),
    'payload_entropy': np.random.uniform(0, 8, n_samples),
    'packet_rate': np.random.uniform(1, 100, n_samples),
    'burst_count': np.random.randint(0, 10, n_samples),
    'connection_symmetry': np.random.uniform(0, 1, n_samples),
    'label': np.random.randint(0, 2, n_samples)  # 0=benign, 1=exfil
}

df = pd.DataFrame(data)
df.to_csv('tests/data/dummy_training.csv', index=False)
print("✓ Created dummy training data: tests/data/dummy_training.csv")
EOF

# Train model with dummy data
python ml/train_model.py \
  --data tests/data/dummy_training.csv \
  --model-type random_forest \
  --output tests/models/test_model.pkl
```

### 4. Test Inference Engine

```bash
# Test inference with dummy model
python << 'EOF'
from ml.inference_engine import RealtimeInferenceEngine
from ml.feature_extractor import VNCFeatureExtractor
from scapy.all import IP, TCP, Raw
import time

# Create test packets
packets = []
for i in range(20):
    pkt = IP(src="192.168.1.50", dst="172.25.0.10") / \
          TCP(sport=45678, dport=5900) / \
          Raw(load=b"TestData" * 100)
    pkt.time = time.time() + i * 0.1
    packets.append(pkt)

# Save as PCAP
from scapy.all import wrpcap
wrpcap('tests/data/test_session.pcap', packets)
print("✓ Created test PCAP: tests/data/test_session.pcap")

# Test inference (if model exists)
try:
    engine = RealtimeInferenceEngine(
        model_path='ml/models/vnc_detector_v1.pkl'
    )
    result = engine.analyze_session(pcap_path='tests/data/test_session.pcap')
    print(f"✓ Inference successful!")
    print(f"  - Prediction: {result.get('prediction', 'N/A')}")
    print(f"  - Confidence: {result.get('confidence', 0):.2%}")
except FileNotFoundError:
    print("⚠ Model not found - train a model first")
except Exception as e:
    print(f"ℹ Inference test skipped: {e}")
EOF
```

### 5. Test Dashboard

```bash
# Start dashboard in test mode
streamlit run dashboard/app.py
# Then open http://localhost:8501 in your browser
```

### 6. Integration Test

```bash
# Create test directory structure
mkdir -p tests/data/monitor/{pcap,alerts}

# Run integration with test data
python ml/integration.py \
  --config ml/config/development.yaml \
  --process tests/data/monitor/pcap
```

---

## Running Automated Tests

### Install Test Dependencies

```bash
pip install pytest pytest-cov
```

### Run All Tests

```bash
# Basic test run
pytest tests/ -v

# With coverage report
pytest tests/ --cov=ml --cov-report=html --cov-report=term

# View coverage report
open htmlcov/index.html  # On Mac
# xdg-open htmlcov/index.html  # On Linux
```

### Test Individual Components

```bash
# Feature extraction only
pytest tests/test_feature_extraction.py -v

# ML pipeline only
pytest tests/test_ml_pipeline.py -v

# Performance tests only
pytest tests/test_performance.py -v
```

---

## Docker Testing

```bash
# Build containers
docker-compose build

# Test ML pipeline container
docker-compose run ml-pipeline python -c "from ml.feature_extractor import VNCFeatureExtractor; print('✓ Import OK')"

# Test dashboard container
docker-compose run dashboard python -c "import streamlit; print('✓ Streamlit OK')"
```

---

## Troubleshooting Tests

### Scapy Import Errors

```bash
# Install scapy
pip install scapy

# On Linux, may need libpcap
sudo apt-get install libpcap-dev
```

### Missing Test Data

```bash
# Create test data directory
mkdir -p tests/data

# Generate synthetic data
python tests/generate_test_data.py
```

### Model Not Found Errors

This is expected if you haven't trained a model yet. Either:
1. Train a model first (see section 3 above)
2. Skip tests that require a model

---

## Performance Testing

```bash
# Test feature extraction speed
pytest tests/test_performance.py::test_feature_extraction_speed -v

# Test inference latency
pytest tests/test_performance.py::test_model_inference_latency -v
```

---

## What to Expect

### ✅ Successful Test Output

```
tests/test_feature_extraction.py::test_basic_extraction PASSED
tests/test_feature_extraction.py::test_entropy_calculation PASSED
tests/test_feature_extraction.py::test_burst_detection PASSED

========== 3 passed in 2.34s ==========
```

### ⚠️ Expected Warnings

- Model file not found (if not trained yet)
- PCAP file not found (if no real data)
- Some optional packages not installed (xgboost, shap)

These are normal and won't prevent testing basic functionality.

---

## Next Steps After Testing

1. **If tests pass**: System is working! Proceed to collect real training data
2. **If tests fail**: Check error messages and dependencies
3. **To test with real data**: Place PCAP files in appropriate directories

---

## Quick Validation Command

Run this to validate your installation:

```bash
python -c "
import sys
print('Python version:', sys.version)

try:
    import numpy, pandas, sklearn
    print('✓ Core ML packages installed')
except ImportError as e:
    print('✗ Missing core packages:', e)

try:
    import scapy
    print('✓ Scapy installed')
except ImportError:
    print('✗ Scapy not installed')

try:
    from ml.feature_extractor import VNCFeatureExtractor
    print('✓ Feature extractor imports OK')
except Exception as e:
    print('✗ Feature extractor import failed:', e)

try:
    from ml.train_model import VNCExfiltrationDetector
    print('✓ ML trainer imports OK')
except Exception as e:
    print('✗ ML trainer import failed:', e)

print('\nSystem validation complete!')
"
```
