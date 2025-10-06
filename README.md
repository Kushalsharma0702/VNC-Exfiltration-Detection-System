# VNC Exfiltration Detection System - ML Enhanced

A comprehensive machine learning-enhanced system for detecting VNC data exfiltration through behavioral analysis.

## 🎯 Features

- **30+ Behavioral Features**: Temporal, volume, protocol, statistical, and behavioral analysis
- **Multiple ML Models**: Random Forest, XGBoost, Isolation Forest, One-Class SVM
- **Real-time Inference**: Sub-2-second detection with confidence scoring
- **Explainable AI**: SHAP values explain every prediction
- **Interactive Dashboard**: Streamlit-based UI with live monitoring
- **Automated Reporting**: Incident, daily, weekly, and compliance reports
- **Full Integration**: Seamlessly extends existing monitoring infrastructure

## 📋 Table of Contents

- [Quick Start](#quick-start)
- [Installation](#installation)
- [Architecture](#architecture)
- [Usage](#usage)
- [Configuration](#configuration)
- [Dashboard](#dashboard)
- [API Reference](#api-reference)
- [Development](#development)
- [Testing](#testing)

## 🚀 Quick Start

### Prerequisites

- Python 3.9+
- Docker & Docker Compose (optional)
- 4GB RAM minimum
- 20GB disk space

### Installation

```bash
# Clone repository
git clone <repository-url>
cd SIH-2

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Create directories
mkdir -p ml/models ml/reports ml/features monitor/pcap monitor/alerts data logs
```

### Train Initial Model

```bash
# Prepare training data (place labeled PCAP files in training_data/)
python ml/train_model.py \
  --data training_data/ \
  --model-type random_forest \
  --optimize \
  --output ml/models/vnc_detector_v1.pkl
```

### Start the System

```bash
# Option 1: Run inference engine
python ml/integration.py \
  --config ml/config/production.yaml \
  --watch monitor/pcap

# Option 2: Start dashboard
streamlit run dashboard/app.py

# Option 3: Docker Compose
docker-compose up -d
```

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────┐
│              VNC Network Traffic                │
└──────────────────┬──────────────────────────────┘
                   │
         ┌─────────▼─────────┐
         │  Monitor Service  │
         │  (tcpdump +       │
         │   analyze.py)     │
         └─────────┬─────────┘
                   │
         ┏━━━━━━━━━▼━━━━━━━━━┓
         ┃  PCAP Files +     ┃
         ┃  Alert JSONs      ┃
         ┗━━━━━━━━┬━━━━━━━━━━┛
                  │
         ┌────────▼────────┐
         │  ML Pipeline    │
         ├─────────────────┤
         │ • Feature       │
         │   Extractor     │
         │ • Inference     │
         │   Engine        │
         │ • Auto Reporter │
         └────────┬────────┘
                  │
         ┌────────▼────────┐
         │   Dashboard     │
         │  (Streamlit)    │
         └─────────────────┘
```

## 📊 ML Pipeline Components

### 1. Feature Extractor (`ml/feature_extractor.py`)

Extracts 30+ behavioral features from VNC sessions:

```python
from ml.feature_extractor import VNCFeatureExtractor

# Extract from PCAP file
extractor = VNCFeatureExtractor(pcap_path='session.pcap')
features = extractor.extract_features()

print(f"Duration: {features['duration_seconds']}s")
print(f"Bytes: {features['total_bytes']:,}")
print(f"Entropy: {features['payload_entropy']:.2f}")
```

**Feature Categories:**
- **Temporal**: Duration, packet timing, time of day
- **Volume**: Bytes transferred, packet counts, rates
- **Protocol**: VNC handshakes, screen updates, file transfers
- **Statistical**: Entropy, distributions, symmetry
- **Behavioral**: Bursts, idle periods, connection patterns

### 2. Model Training (`ml/train_model.py`)

Train and evaluate ML models:

```bash
# Train with hyperparameter optimization
python ml/train_model.py \
  --data training_data/ \
  --model-type random_forest \
  --optimize \
  --output ml/models/vnc_detector_v1.pkl

# Supported models:
# - random_forest: Ensemble learning (recommended)
# - xgboost: Gradient boosting
# - isolation_forest: Unsupervised anomaly detection
# - one_class_svm: Novelty detection
```

**Training Output:**
- Trained model: `ml/models/vnc_detector_v1.pkl`
- Metrics: `ml/reports/training_metrics.json`
- Feature importance: `ml/reports/feature_importance.png`
- ROC curve: `ml/reports/roc_curve.png`

### 3. Real-time Inference (`ml/inference_engine.py`)

Analyze sessions in real-time:

```python
from ml.inference_engine import RealtimeInferenceEngine

# Initialize engine
engine = RealtimeInferenceEngine(
    model_path='ml/models/vnc_detector_v1.pkl',
    config={'confidence_threshold': 0.7}
)

# Analyze single session
result = engine.analyze_session(pcap_path='suspicious.pcap')

print(f"Prediction: {result['prediction']}")
print(f"Confidence: {result['confidence']:.2%}")
print(f"Risk Level: {result['risk_level']}")
```

**Result Format:**
```json
{
  "session_id": "192.168.1.50:45678->172.25.0.10:5900",
  "prediction": "exfiltration",
  "confidence": 0.94,
  "anomaly_score": 9.4,
  "risk_level": "high",
  "primary_indicators": [
    "Large data transfer (2,345,678 bytes)",
    "High payload entropy (7.8)",
    "Off-hours activity"
  ],
  "recommended_actions": [
    "Review PCAP file for sensitive data patterns",
    "Block source IP temporarily",
    "Audit VNC server for file transfer settings"
  ]
}
```

### 4. Automated Reporting (`ml/auto_reporter.py`)

Generate comprehensive security reports:

```python
from ml.auto_reporter import AutoReporter

reporter = AutoReporter()

# Incident report (real-time)
incident_report = reporter.generate_incident_report(alert, ml_result)

# Daily summary
daily_report = reporter.generate_daily_report('2025-10-07')

# Weekly trend analysis
weekly_report = reporter.generate_weekly_report('2025-10-01')
```

### 5. Integration (`ml/integration.py`)

Integrate with existing monitor:

```bash
# Watch directory for new PCAPs
python ml/integration.py \
  --config ml/config/production.yaml \
  --watch monitor/pcap

# Process existing PCAPs
python ml/integration.py \
  --config ml/config/production.yaml \
  --process monitor/pcap

# Single file analysis
python ml/integration.py \
  --config ml/config/production.yaml \
  --pcap suspicious_session.pcap
```

## ⚙️ Configuration

Edit `ml/config/production.yaml`:

```yaml
ml_pipeline:
  model_path: "ml/models/vnc_detector_v1.pkl"
  
  inference:
    confidence_threshold: 0.7
    risk_thresholds:
      critical: 0.95
      high: 0.85
      medium: 0.70
      low: 0.50

dashboard:
  update_interval: 5  # seconds
  port: 8501

reporting:
  daily_report:
    enabled: true
    time: "08:00"
    recipients:
      - "security-team@company.com"

notifications:
  enabled: true
  channels:
    - email
  thresholds:
    notify_on_risk_level:
      - high
      - critical
```

## 📊 Dashboard

Start the interactive dashboard:

```bash
streamlit run dashboard/app.py
```

Access at: `http://localhost:8501`

**Dashboard Pages:**

1. **Real-time Monitoring**
   - Live alert feed
   - Active session tracking
   - Risk metrics (KPIs)
   - Alert timeline chart

2. **Alert Details**
   - Deep dive into specific alerts
   - SHAP explanations
   - Traffic visualization
   - Recommended actions

3. **Model Performance**
   - Accuracy metrics
   - ROC/PR curves
   - Feature importance
   - Drift detection

4. **Reports**
   - Generate on-demand reports
   - View historical summaries
   - Export to PDF/CSV

## 🔍 Usage Examples

### Example 1: Analyze PCAP File

```python
from ml.feature_extractor import VNCFeatureExtractor
from ml.inference_engine import RealtimeInferenceEngine

# Extract features
extractor = VNCFeatureExtractor(pcap_path='session.pcap')
features = extractor.extract_features()

# Save features
extractor.save_features('session_features.json')

# Run inference
engine = RealtimeInferenceEngine(model_path='ml/models/vnc_detector_v1.pkl')
result = engine.analyze_session(pcap_path='session.pcap')

print(f"Risk Level: {result['risk_level']}")
```

### Example 2: Batch Analysis

```python
from ml.inference_engine import RealtimeInferenceEngine
from pathlib import Path

engine = RealtimeInferenceEngine(model_path='ml/models/vnc_detector_v1.pkl')

# Analyze multiple files
pcap_files = list(Path('monitor/pcap').glob('*.pcap'))
results_df = engine.batch_analyze([str(f) for f in pcap_files])

# Save results
results_df.to_csv('batch_results.csv', index=False)

# Statistics
stats = engine.get_statistics()
print(f"Exfiltration detected: {stats['exfiltration_count']}/{stats['total_predictions']}")
```

### Example 3: Custom Model Training

```python
from ml.train_model import VNCExfiltrationDetector

# Initialize detector
detector = VNCExfiltrationDetector(model_type='xgboost')

# Load data
X, y = detector.load_training_data('training_data/')

# Split
from sklearn.model_selection import train_test_split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.15, random_state=42)

# Train with hyperparameter optimization
detector.train(X_train, y_train, optimize_hyperparameters=True)

# Evaluate
metrics = detector.evaluate(X_test, y_test)
print(f"F1 Score: {metrics['f1_score']:.4f}")

# Save
detector.save_model('ml/models/custom_model.pkl')
```

## 🧪 Testing

Run the test suite:

```bash
# Install test dependencies
pip install pytest pytest-cov

# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=ml --cov-report=html

# Run specific test module
pytest tests/test_feature_extraction.py -v

# Run performance tests
pytest tests/test_performance.py -v
```

## 🐳 Docker Deployment

### Build and Start

```bash
# Build images
docker-compose build

# Start services
docker-compose up -d

# View logs
docker-compose logs -f ml-pipeline
docker-compose logs -f dashboard

# Stop services
docker-compose down
```

### Docker Compose Services

- `ml-pipeline`: Inference engine watching for PCAPs
- `dashboard`: Streamlit dashboard on port 8501
- `postgres`: PostgreSQL database (production)

## 📈 Performance

- **Feature Extraction**: < 1 second per session
- **ML Inference**: < 0.5 seconds per prediction
- **Total Processing**: < 2 seconds end-to-end
- **Accuracy**: > 90% (with proper training data)
- **False Positive Rate**: < 5%

## 🔒 Security Considerations

- **Data Privacy**: PCAP files contain sensitive network data
- **Access Control**: Implement authentication for dashboard
- **Encryption**: Enable encryption for database and reports
- **Audit Logging**: All predictions and actions are logged
- **Rate Limiting**: Configure to prevent abuse

## 📚 Documentation

Full documentation available in `docs/`:

- [User Guide](docs/USER_GUIDE.md) - End-user documentation
- [Admin Guide](docs/ADMIN_GUIDE.md) - System administration
- [API Reference](docs/API_REFERENCE.md) - API documentation
- [Architecture](docs/ARCHITECTURE.md) - System design

## 🤝 Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

## 📝 License

This project is licensed under the MIT License - see LICENSE file for details.

## 🙏 Acknowledgments

- Built for SIH-2 Smart India Hackathon
- Uses scikit-learn, XGBoost, and SHAP for ML
- Dashboard powered by Streamlit
- Network analysis with Scapy

## 📧 Support

For issues and questions:
- Open an issue on GitHub
- Email: security-team@company.com

## 🗺️ Roadmap

- [ ] Add LSTM autoencoder for sequence modeling
- [ ] Implement online learning for continuous improvement
- [ ] Add threat intelligence integration (IP reputation)
- [ ] Implement automated model retraining
- [ ] Add support for TLS-encrypted VNC traffic
- [ ] Mobile app for alert notifications
- [ ] Integration with SIEM systems (Splunk, ELK)

---

**Built with ❤️ for network security**
