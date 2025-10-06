# Quick Reference Guide
## VNC Exfiltration Detection System

### 🚀 Common Commands

#### Setup & Installation
```bash
# Initial setup
python setup.py

# Install dependencies only
pip install -r requirements.txt

# Create directories
mkdir -p ml/models ml/reports monitor/pcap monitor/alerts data logs
```

#### Training
```bash
# Basic training
python ml/train_model.py --data training_data/ --output ml/models/model.pkl

# Training with optimization
python ml/train_model.py \
  --data training_data/ \
  --model-type random_forest \
  --optimize \
  --output ml/models/vnc_detector_v1.pkl

# Training with XGBoost
python ml/train_model.py \
  --data training_data/ \
  --model-type xgboost \
  --output ml/models/xgb_model.pkl
```

#### Feature Extraction
```bash
# Extract from single PCAP
python ml/feature_extractor.py session.pcap

# Extract features and save to JSON
python -c "
from ml.feature_extractor import VNCFeatureExtractor
extractor = VNCFeatureExtractor(pcap_path='session.pcap')
extractor.save_features('features.json')
"
```

#### Inference
```bash
# Analyze single file
python ml/inference_engine.py \
  --model ml/models/vnc_detector_v1.pkl \
  --pcap suspicious_session.pcap

# Watch directory (continuous monitoring)
python ml/inference_engine.py \
  --model ml/models/vnc_detector_v1.pkl \
  --watch monitor/pcap

# Batch analysis
python ml/inference_engine.py \
  --model ml/models/vnc_detector_v1.pkl \
  --batch monitor/pcap
```

#### Integration
```bash
# Start integrated pipeline
python ml/integration.py \
  --config ml/config/production.yaml \
  --watch monitor/pcap

# Process existing files
python ml/integration.py \
  --config ml/config/production.yaml \
  --process monitor/pcap

# Single file with integration
python ml/integration.py \
  --config ml/config/production.yaml \
  --pcap suspicious.pcap
```

#### Dashboard
```bash
# Start dashboard
streamlit run dashboard/app.py

# Start on specific port
streamlit run dashboard/app.py --server.port 8502

# Start with custom config
STREAMLIT_SERVER_PORT=8501 streamlit run dashboard/app.py
```

#### Docker
```bash
# Build and start all services
docker-compose up -d

# View logs
docker-compose logs -f
docker-compose logs -f ml-pipeline
docker-compose logs -f dashboard

# Restart services
docker-compose restart

# Stop services
docker-compose down

# Rebuild after code changes
docker-compose up -d --build
```

#### Testing
```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=ml --cov-report=html

# Run specific test
pytest tests/test_feature_extraction.py -v

# Run specific test function
pytest tests/test_feature_extraction.py::test_entropy_calculation -v
```

### 📊 Python API Examples

#### Feature Extraction
```python
from ml.feature_extractor import VNCFeatureExtractor

# From PCAP file
extractor = VNCFeatureExtractor(pcap_path='session.pcap')
features = extractor.extract_features()

# From packet list
from scapy.all import rdpcap
packets = rdpcap('session.pcap')
extractor = VNCFeatureExtractor(packets=packets)
features = extractor.extract_features()

# Save features
extractor.save_features('output.json', format='json')
df = extractor.to_dataframe()
df.to_csv('features.csv', index=False)
```

#### Model Training
```python
from ml.train_model import VNCExfiltrationDetector
from sklearn.model_selection import train_test_split

# Initialize
detector = VNCExfiltrationDetector(model_type='random_forest')

# Load data
X, y = detector.load_training_data('training_data/')

# Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.15, random_state=42, stratify=y
)

# Train
detector.train(X_train, y_train, optimize_hyperparameters=True)

# Evaluate
metrics = detector.evaluate(X_test, y_test)
print(f"F1 Score: {metrics['f1_score']:.4f}")

# Save
detector.save_model('ml/models/my_model.pkl')
```

#### Real-time Inference
```python
from ml.inference_engine import RealtimeInferenceEngine

# Initialize
engine = RealtimeInferenceEngine(
    model_path='ml/models/vnc_detector_v1.pkl',
    config={'confidence_threshold': 0.7}
)

# Analyze session
result = engine.analyze_session(pcap_path='session.pcap')

print(f"Prediction: {result['prediction']}")
print(f"Confidence: {result['confidence']:.2%}")
print(f"Risk: {result['risk_level']}")
print(f"Indicators: {result['primary_indicators']}")

# Batch analysis
from pathlib import Path
pcap_files = list(Path('monitor/pcap').glob('*.pcap'))
results_df = engine.batch_analyze([str(f) for f in pcap_files])
results_df.to_csv('results.csv', index=False)
```

#### Report Generation
```python
from ml.auto_reporter import AutoReporter

reporter = AutoReporter()

# Incident report
alert = {
    'alert_id': 'alert_001',
    'src_ip': '192.168.1.50',
    'bytes_sent': 5_000_000,
    'timestamp': '2025-10-07T14:00:00Z',
}

ml_result = {
    'prediction': 'exfiltration',
    'confidence': 0.95,
    'risk_level': 'high',
    'primary_indicators': ['Large transfer', 'High entropy'],
}

report = reporter.generate_incident_report(alert, ml_result)

# Daily report
daily_report = reporter.generate_daily_report('2025-10-07')

# Weekly report
weekly_report = reporter.generate_weekly_report('2025-10-01')
```

### 🔧 Configuration

#### Key Configuration Options (`ml/config/production.yaml`)

```yaml
# Model settings
ml_pipeline:
  model_path: "ml/models/vnc_detector_v1.pkl"
  
  inference:
    confidence_threshold: 0.7  # Adjust for sensitivity
    risk_thresholds:
      critical: 0.95
      high: 0.85
      medium: 0.70
      low: 0.50

# Dashboard settings
dashboard:
  update_interval: 5  # Auto-refresh seconds
  port: 8501

# Notifications
notifications:
  enabled: true
  channels:
    - email
  thresholds:
    notify_on_risk_level:
      - high
      - critical
```

### 📈 Performance Tuning

#### Increase Inference Speed
```yaml
ml_pipeline:
  inference:
    batch_size: 64  # Process in larger batches
    workers: 4      # Parallel workers
```

#### Reduce Memory Usage
```yaml
dashboard:
  data_retention_days: 30  # Keep less historical data
```

#### Adjust Detection Sensitivity
```yaml
ml_pipeline:
  inference:
    confidence_threshold: 0.8  # Higher = fewer alerts
```

### 🐛 Troubleshooting

#### Model not found
```bash
# Check if model exists
ls -lh ml/models/vnc_detector_v1.pkl

# Train a new model
python ml/train_model.py --data training_data/ --output ml/models/vnc_detector_v1.pkl
```

#### PCAP files not being processed
```bash
# Check permissions
ls -la monitor/pcap/

# Check if files are actually .pcap
file monitor/pcap/*

# Check logs
tail -f logs/ml_pipeline.log
```

#### Dashboard not loading
```bash
# Check if Streamlit is installed
pip install streamlit

# Check port availability
lsof -i :8501

# Run on different port
streamlit run dashboard/app.py --server.port 8502
```

#### Import errors
```bash
# Reinstall dependencies
pip install -r requirements.txt

# Check Python path
python -c "import sys; print('\n'.join(sys.path))"
```

### 📝 File Locations

| Component | Location |
|-----------|----------|
| ML Models | `ml/models/` |
| Configuration | `ml/config/` |
| Reports | `ml/reports/` |
| PCAP Files | `monitor/pcap/` |
| Alerts | `monitor/alerts/` |
| Logs | `logs/` |
| Training Data | `training_data/` |

### 🔗 Useful Links

- Dashboard: http://localhost:8501
- Model Directory: `ml/models/`
- Config: `ml/config/production.yaml`
- Documentation: `README.md`
- Tests: `tests/`

### 💡 Tips

1. **Start Small**: Test with a few PCAP files first
2. **Monitor Logs**: Keep an eye on `logs/ml_pipeline.log`
3. **Adjust Thresholds**: Fine-tune risk thresholds based on your environment
4. **Regular Retraining**: Retrain model monthly with new labeled data
5. **Backup Models**: Keep previous model versions
6. **Test Changes**: Use development config for testing

### 🆘 Getting Help

```bash
# Show help for any script
python ml/train_model.py --help
python ml/inference_engine.py --help
python ml/integration.py --help

# Run tests to verify setup
pytest tests/ -v

# Check system status
python -c "from ml.inference_engine import RealtimeInferenceEngine; print('✓ System OK')"
```

---

**Keep this guide handy for quick reference!**
