# Model Storage Directory

This directory stores trained ML models.

## Model Files

- `vnc_detector_v1.pkl` - Production model (Random Forest)
- `vnc_detector_dev.pkl` - Development model
- `preprocessor.pkl` - Feature preprocessor/scaler

## Model Card Template

For each model, create a `model_card_<version>.md` with:

### Model Information
- **Model Type**: Random Forest / XGBoost / Isolation Forest / One-Class SVM
- **Version**: v1.0.0
- **Training Date**: YYYY-MM-DD
- **Trained By**: Team/Individual name

### Training Data
- **Dataset Size**: X samples
- **Class Distribution**: Benign: X, Exfiltration: Y
- **Features**: 30+ behavioral features
- **Data Sources**: PCAP files from VNC sessions

### Performance Metrics
- **Accuracy**: X.XX%
- **Precision**: X.XX%
- **Recall**: X.XX%
- **F1-Score**: X.XX%
- **ROC-AUC**: X.XX
- **False Positive Rate**: X.XX%

### Model Parameters
```yaml
n_estimators: 200
max_depth: 20
min_samples_split: 5
random_state: 42
```

### Feature Importance (Top 10)
1. total_bytes
2. payload_entropy
3. burst_count
4. connection_symmetry
5. duration_seconds
6. ...

### Known Limitations
- Performance degrades on encrypted VNC traffic
- Requires minimum 100 training samples
- May have higher false positives during off-hours

### Usage
```python
from ml.train_model import VNCExfiltrationDetector

detector = VNCExfiltrationDetector()
detector.load_model('ml/models/vnc_detector_v1.pkl')

# Make predictions
labels, scores = detector.predict(features_df)
```

### Changelog
- **v1.0.0** (2025-10-07): Initial release
