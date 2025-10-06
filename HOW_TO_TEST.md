# 🧪 How to Test - Quick Start Guide

## ✅ System Status: WORKING!

Your VNC exfiltration detection system is fully functional! Here's how to test it.

---

## 🚀 Fastest Test (30 seconds)

Just run this command:

```bash
python3 tests/simple_test.py
```

**What it does:**
- ✅ Tests feature extraction (52 features)
- ✅ Checks if test data exists
- ✅ Loads trained model
- ✅ Runs inference on sample PCAPs

**Expected output:**
```
✓ SUCCESS - Extracted 52 features
✓ Benign PCAP exists
✓ Exfiltration PCAP exists
✓ Model loaded successfully!
  Prediction: ✅ BENIGN
  Confidence: 31.5%
```

---

## 📋 5 Ways to Test

### 1️⃣ Quick Feature Test (10 seconds)
Test feature extraction only:

```bash
python3 -c "
from ml.feature_extractor import VNCFeatureExtractor
from scapy.all import IP, TCP, Raw

packets = [IP()/TCP()/Raw(b'test'*100) for _ in range(10)]
features = VNCFeatureExtractor(packets=packets).extract_features()
print(f'✓ Extracted {len(features)} features')
"
```

### 2️⃣ Interactive Test (30 seconds)
```bash
python3 tests/simple_test.py
```

### 3️⃣ End-to-End Test (1 minute)
```bash
python3 tests/test_e2e.py
```

### 4️⃣ Unit Tests with pytest (1 minute)
```bash
pytest tests/test_feature_extraction.py -v
```

### 5️⃣ Full Automated Test (2-3 minutes)
```bash
./quick_test.sh
```

---

## 📊 What's Already Tested

✅ **Feature Extraction** - 52 features extracted from synthetic packets
✅ **Test Data** - 200 training samples generated (100 benign + 100 exfil)
✅ **Model Training** - Random Forest trained with 100% test accuracy
✅ **Inference** - Predictions working on sample PCAPs
✅ **File I/O** - Model saving/loading working

---

## 🎯 Test Your Own PCAP

If you have a VNC PCAP file:

```bash
python3 -c "
from ml.inference_engine import RealtimeInferenceEngine

engine = RealtimeInferenceEngine(model_path='ml/models/test_model.pkl')
result = engine.analyze_session(pcap_path='YOUR_FILE.pcap')

print(f\"Prediction: {result['prediction']}\")
print(f\"Confidence: {result['confidence']:.2%}\")
print(f\"Risk: {result['risk_level']}\")
"
```

---

## 🐛 Troubleshooting

### "No module named 'scapy'"
```bash
pip install scapy
```

### "No module named 'imblearn'"
```bash
pip install imbalanced-learn
```

### "No test data found"
```bash
python3 tests/generate_test_data.py
```

### "No model found"
```bash
python3 ml/train_model.py --data tests/data/training_data.csv
```

---

## 📚 Testing Documentation

- **TESTING_GUIDE.md** - Comprehensive testing instructions
- **TEST_RESULTS.md** - Detailed test results and benchmarks
- **tests/simple_test.py** - Interactive test script
- **tests/test_e2e.py** - End-to-end test suite
- **tests/generate_test_data.py** - Test data generator

---

## 🎨 Test with Dashboard

```bash
# Install dashboard dependencies
pip install streamlit plotly

# Start dashboard
streamlit run dashboard/app.py

# Open browser to http://localhost:8501
```

---

## 🔧 Advanced Testing

### Test with Docker
```bash
docker-compose build
docker-compose up -d
docker-compose logs -f ml-pipeline
```

### Performance Testing
```bash
pytest tests/test_performance.py -v
```

### Test Coverage
```bash
pytest tests/ --cov=ml --cov-report=html
open htmlcov/index.html
```

---

## ✨ What You Can Test Right Now

Since we already generated test data and trained a model:

```bash
# 1. Test feature extraction
python3 tests/simple_test.py

# 2. Analyze benign PCAP
python3 -c "
from ml.inference_engine import RealtimeInferenceEngine
engine = RealtimeInferenceEngine(model_path='ml/models/test_model.pkl')
result = engine.analyze_session(pcap_path='tests/data/sample_benign.pcap')
print(f'Result: {result}')
"

# 3. Analyze exfiltration PCAP
python3 -c "
from ml.inference_engine import RealtimeInferenceEngine
engine = RealtimeInferenceEngine(model_path='ml/models/test_model.pkl')
result = engine.analyze_session(pcap_path='tests/data/sample_exfil.pcap')
print(f'Result: {result}')
"

# 4. Extract features from PCAP
python3 -c "
from ml.feature_extractor import VNCFeatureExtractor
features = VNCFeatureExtractor(pcap_path='tests/data/sample_benign.pcap').extract_features()
import json
print(json.dumps(features, indent=2))
"
```

---

## 📈 Expected Performance

| Test | Time | Status |
|------|------|--------|
| Feature extraction | ~1.5s | ✅ Working |
| Model training | ~0.5s | ✅ Working |
| Inference | <1s | ✅ Working |
| Simple test | 30s | ✅ Working |
| E2E test | 1min | ✅ Working |

---

## 🎓 Next Steps

1. **Test with real data**: Replace synthetic PCAPs with real VNC traffic
2. **Retrain model**: Use real labeled data for better accuracy
3. **Deploy**: Use Docker or standalone Python
4. **Monitor**: Check dashboard for real-time detection

---

## 💡 Tips

- Start with `simple_test.py` - it's the easiest way to verify everything works
- Use synthetic test data for development (already generated)
- Use real VNC PCAPs for production model training
- Check `TEST_RESULTS.md` for detailed benchmark results

---

## 🆘 Need Help?

1. Check **TESTING_GUIDE.md** for detailed instructions
2. Check **TEST_RESULTS.md** for what should happen
3. Check **README.md** for system overview
4. Check **API_REFERENCE.md** for code documentation

---

**System Status: ✅ READY TO TEST**

All components working, test data generated, model trained!
