# API Reference
## VNC Exfiltration Detection System

### Overview

This document provides detailed API reference for all major components of the VNC Exfiltration Detection System.

---

## ml.feature_extractor

### VNCFeatureExtractor

Extract behavioral features from VNC PCAP files.

#### Constructor

```python
VNCFeatureExtractor(pcap_path=None, packets=None)
```

**Parameters:**
- `pcap_path` (str, optional): Path to PCAP file
- `packets` (list, optional): List of scapy packets

**Example:**
```python
from ml.feature_extractor import VNCFeatureExtractor

# From file
extractor = VNCFeatureExtractor(pcap_path='session.pcap')

# From packets
extractor = VNCFeatureExtractor(packets=packet_list)
```

#### Methods

##### extract_features()

Extract all features from packets.

```python
extract_features() -> Dict
```

**Returns:** Dictionary with 30+ features

**Example:**
```python
features = extractor.extract_features()
print(f"Total bytes: {features['total_bytes']}")
```

##### calculate_entropy(data)

Calculate Shannon entropy of byte sequence.

```python
calculate_entropy(data: bytes) -> float
```

**Parameters:**
- `data` (bytes): Byte sequence to analyze

**Returns:** Entropy value (0-8 bits)

##### to_dataframe()

Convert features to pandas DataFrame.

```python
to_dataframe() -> pd.DataFrame
```

**Returns:** Single-row DataFrame with features

##### save_features(output_path, format='json')

Save features to file.

```python
save_features(output_path: str, format: str = 'json')
```

**Parameters:**
- `output_path` (str): Output file path
- `format` (str): 'json' or 'csv'

---

## ml.train_model

### VNCExfiltrationDetector

ML model for VNC exfiltration detection.

#### Constructor

```python
VNCExfiltrationDetector(model_type='random_forest')
```

**Parameters:**
- `model_type` (str): Model type - 'random_forest', 'xgboost', 'isolation_forest', 'one_class_svm'

**Example:**
```python
from ml.train_model import VNCExfiltrationDetector

detector = VNCExfiltrationDetector(model_type='random_forest')
```

#### Methods

##### load_training_data(data_path)

Load training data from file or directory.

```python
load_training_data(data_path: str) -> Tuple[pd.DataFrame, np.ndarray]
```

**Parameters:**
- `data_path` (str): Path to CSV file or directory of JSON files

**Returns:** Tuple of (features DataFrame, labels array)

##### train(X_train, y_train, optimize_hyperparameters=False)

Train the model.

```python
train(X_train: pd.DataFrame, y_train: np.ndarray, 
      optimize_hyperparameters: bool = False)
```

**Parameters:**
- `X_train` (DataFrame): Training features
- `y_train` (array): Training labels
- `optimize_hyperparameters` (bool): Whether to run hyperparameter tuning

##### evaluate(X_test, y_test)

Evaluate model performance.

```python
evaluate(X_test: pd.DataFrame, y_test: np.ndarray) -> Dict
```

**Returns:** Dictionary with metrics (accuracy, precision, recall, F1, AUC-ROC)

##### predict(features)

Make predictions.

```python
predict(features: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]
```

**Returns:** Tuple of (labels, confidence scores)

##### save_model(path)

Save trained model.

```python
save_model(path: str)
```

##### load_model(path)

Load pretrained model.

```python
load_model(path: str)
```

---

## ml.inference_engine

### RealtimeInferenceEngine

Real-time ML inference engine.

#### Constructor

```python
RealtimeInferenceEngine(model_path: str, config: Dict = None)
```

**Parameters:**
- `model_path` (str): Path to trained model
- `config` (dict, optional): Configuration dictionary

**Example:**
```python
from ml.inference_engine import RealtimeInferenceEngine

engine = RealtimeInferenceEngine(
    model_path='ml/models/vnc_detector_v1.pkl',
    config={'confidence_threshold': 0.7}
)
```

#### Methods

##### analyze_session(pcap_path=None, packets=None)

Analyze VNC session.

```python
analyze_session(pcap_path: str = None, 
                packets: list = None) -> Dict
```

**Returns:** Analysis results with prediction, confidence, risk level, etc.

**Example:**
```python
result = engine.analyze_session(pcap_path='session.pcap')

print(f"Prediction: {result['prediction']}")
print(f"Confidence: {result['confidence']:.2%}")
print(f"Risk: {result['risk_level']}")
```

##### batch_analyze(pcap_files)

Analyze multiple sessions.

```python
batch_analyze(pcap_files: List[str]) -> pd.DataFrame
```

**Parameters:**
- `pcap_files` (list): List of PCAP file paths

**Returns:** DataFrame with results for all sessions

##### get_statistics()

Get inference engine statistics.

```python
get_statistics() -> Dict
```

**Returns:** Statistics dictionary

---

## ml.auto_reporter

### AutoReporter

Automated report generation.

#### Constructor

```python
AutoReporter(config: Dict = None)
```

**Example:**
```python
from ml.auto_reporter import AutoReporter

reporter = AutoReporter()
```

#### Methods

##### generate_incident_report(alert, ml_result)

Generate incident report.

```python
generate_incident_report(alert: Dict, ml_result: Dict) -> Dict
```

**Parameters:**
- `alert` (dict): Alert data
- `ml_result` (dict): ML analysis results

**Returns:** Complete incident report

##### generate_daily_report(date)

Generate daily summary report.

```python
generate_daily_report(date: str) -> Dict
```

**Parameters:**
- `date` (str): Date string (YYYY-MM-DD)

**Returns:** Daily report

##### generate_weekly_report(week_start)

Generate weekly trend report.

```python
generate_weekly_report(week_start: str) -> Dict
```

**Parameters:**
- `week_start` (str): Week start date (YYYY-MM-DD)

**Returns:** Weekly report

---

## ml.integration

### MLMonitorIntegration

Integration with existing monitor.

#### Constructor

```python
MLMonitorIntegration(config_path: str)
```

**Parameters:**
- `config_path` (str): Path to configuration file

**Example:**
```python
from ml.integration import MLMonitorIntegration

integration = MLMonitorIntegration(
    config_path='ml/config/production.yaml'
)
```

#### Methods

##### process_pcap_file(pcap_path)

Process single PCAP file.

```python
process_pcap_file(pcap_path: str) -> Dict
```

**Returns:** Processing results

##### watch_directory(pcap_dir)

Monitor directory for new PCAPs.

```python
watch_directory(pcap_dir: str)
```

**Parameters:**
- `pcap_dir` (str): Directory to monitor

##### process_existing_pcaps(pcap_dir)

Process all existing PCAP files.

```python
process_existing_pcaps(pcap_dir: str)
```

---

## Configuration Schema

### ml/config/production.yaml

#### ml_pipeline

```yaml
ml_pipeline:
  model_path: str                    # Path to model file
  
  inference:
    confidence_threshold: float      # 0.0 - 1.0
    risk_thresholds:
      critical: float                # 0.95
      high: float                    # 0.85
      medium: float                  # 0.70
      low: float                     # 0.50
```

#### dashboard

```yaml
dashboard:
  update_interval: int               # Seconds
  data_retention_days: int           # Days
  host: str                          # "0.0.0.0"
  port: int                          # 8501
```

#### reporting

```yaml
reporting:
  auto_generate: bool                # true/false
  reports_dir: str                   # Path
  
  daily_report:
    enabled: bool
    time: str                        # "08:00"
    recipients: list                 # Email addresses
    formats: list                    # ["pdf", "html", "json"]
```

#### notifications

```yaml
notifications:
  enabled: bool                      # true/false
  channels: list                     # ["email", "slack"]
  
  email:
    smtp_server: str
    smtp_port: int
    from_address: str
    use_tls: bool
```

---

## Data Structures

### Feature Dictionary

```python
{
  "session_id": str,
  "duration_seconds": float,
  "total_bytes": int,
  "packets_total": int,
  "payload_entropy": float,
  "inter_arrival_time_mean": float,
  "packet_rate": float,
  "connection_symmetry": float,
  "burst_count": int,
  # ... 20+ more features
}
```

### ML Result Dictionary

```python
{
  "session_id": str,
  "prediction": str,                 # "benign" or "exfiltration"
  "confidence": float,               # 0.0 - 1.0
  "anomaly_score": float,            # 0 - 10
  "risk_level": str,                 # "low", "medium", "high", "critical"
  "severity": int,                   # 1 - 10
  "features": dict,
  "explanation": dict,               # SHAP values
  "primary_indicators": list,
  "recommended_actions": list,
  "timestamp": str,
  "processing_time_ms": float
}
```

### Alert Dictionary

```python
{
  "alert_id": str,
  "src_ip": str,
  "src_port": int,
  "dst_ip": str,
  "dst_port": int,
  "bytes_sent": int,
  "pcap_file": str,
  "timestamp": str,
  "severity": str,
  "ml_prediction": str,              # From ML enrichment
  "ml_confidence": float,            # From ML enrichment
  "ml_risk_level": str,              # From ML enrichment
  "ml_explanation": dict             # From ML enrichment
}
```

---

## Error Handling

All major functions include error handling. Common exceptions:

- `FileNotFoundError`: File not found
- `ValueError`: Invalid input parameter
- `ImportError`: Required package not installed

**Example:**
```python
try:
    result = engine.analyze_session(pcap_path='session.pcap')
except FileNotFoundError:
    print("PCAP file not found")
except ValueError as e:
    print(f"Invalid input: {e}")
```

---

## Performance Considerations

### Feature Extraction
- Time: < 1 second for typical session (< 1000 packets)
- Memory: ~50MB per session

### ML Inference
- Time: < 0.5 seconds per prediction
- Memory: ~100MB (model loaded)

### Batch Processing
- Throughput: 10-20 sessions/second (depends on CPU)

---

## Version Information

- **API Version**: 1.0.0
- **Python**: 3.9+
- **scikit-learn**: 1.0+
- **Scapy**: 2.4+

---

## See Also

- [README.md](README.md) - Main documentation
- [QUICK_REFERENCE.md](QUICK_REFERENCE.md) - Command reference
- [PROJECT_SUMMARY.md](PROJECT_SUMMARY.md) - Project overview
