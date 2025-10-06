# Installation & Deployment Checklist

## ✅ Pre-Installation

- [ ] **System Requirements Met**
  - [ ] Python 3.9+ installed
  - [ ] 4GB RAM minimum available
  - [ ] 20GB disk space available
  - [ ] Docker installed (if using containers)
  - [ ] Git installed

- [ ] **Network Access**
  - [ ] Internet connection for package downloads
  - [ ] Access to VNC network traffic
  - [ ] Port 8501 available (for dashboard)

## ✅ Installation Steps

### 1. Clone & Setup

- [ ] Clone repository
  ```bash
  git clone <repository-url>
  cd SIH-2
  ```

- [ ] Create virtual environment
  ```bash
  python -m venv venv
  source venv/bin/activate  # Linux/Mac
  # venv\Scripts\activate    # Windows
  ```

- [ ] Run setup script
  ```bash
  python setup.py
  ```

### 2. Install Dependencies

- [ ] Install Python packages
  ```bash
  pip install -r requirements.txt
  ```

- [ ] Verify installations
  ```bash
  python -c "import numpy, pandas, sklearn, scapy; print('✓ Core packages OK')"
  python -c "import streamlit, plotly; print('✓ Dashboard packages OK')"
  python -c "import xgboost, shap; print('✓ ML packages OK')"
  ```

### 3. Create Directory Structure

- [ ] Create directories
  ```bash
  mkdir -p ml/models ml/reports ml/features
  mkdir -p monitor/pcap monitor/alerts
  mkdir -p data logs training_data
  ```

- [ ] Verify structure
  ```bash
  ls -la ml/models ml/reports monitor/pcap
  ```

## ✅ Configuration

### 4. Configure System

- [ ] Review configuration file
  ```bash
  cat ml/config/production.yaml
  ```

- [ ] Update settings (if needed)
  - [ ] Model path
  - [ ] Risk thresholds
  - [ ] Dashboard port
  - [ ] Notification channels
  - [ ] Database settings

- [ ] Create development config (optional)
  ```bash
  cp ml/config/production.yaml ml/config/development.yaml
  # Edit as needed
  ```

## ✅ Training Data Preparation

### 5. Collect Training Data

- [ ] **Benign Traffic**
  - [ ] Collect normal VNC session PCAPs
  - [ ] Label as benign (filename: `benign_*.pcap`)
  - [ ] Place in `training_data/`
  - [ ] Minimum: 50 samples

- [ ] **Exfiltration Traffic**
  - [ ] Collect/simulate exfiltration PCAPs
  - [ ] Label as exfil (filename: `exfil_*.pcap`)
  - [ ] Place in `training_data/`
  - [ ] Minimum: 50 samples

- [ ] Create labels file (optional)
  ```bash
  # Create training_data/labels.csv
  # Format: filename,label
  # Example:
  # session001.pcap,0
  # session002.pcap,1
  ```

- [ ] Verify data
  ```bash
  ls -lh training_data/*.pcap | wc -l
  ```

## ✅ Model Training

### 6. Train ML Model

- [ ] Extract features from training data
  ```bash
  for f in training_data/*.pcap; do
    python ml/feature_extractor.py "$f"
  done
  ```

- [ ] Train model
  ```bash
  python ml/train_model.py \
    --data training_data/ \
    --model-type random_forest \
    --optimize \
    --output ml/models/vnc_detector_v1.pkl
  ```

- [ ] Verify model created
  ```bash
  ls -lh ml/models/vnc_detector_v1.pkl
  ```

- [ ] Review training metrics
  ```bash
  cat ml/reports/training_metrics.json
  ```

## ✅ Testing

### 7. Run Tests

- [ ] Run unit tests
  ```bash
  pytest tests/ -v
  ```

- [ ] Test feature extraction
  ```bash
  pytest tests/test_feature_extraction.py -v
  ```

- [ ] Test inference (if model available)
  ```bash
  # Create test PCAP first
  python ml/inference_engine.py \
    --model ml/models/vnc_detector_v1.pkl \
    --pcap test_session.pcap
  ```

## ✅ Deployment

### 8. Local Deployment

- [ ] **Option A: Direct Python**
  
  - [ ] Start ML pipeline
    ```bash
    python ml/integration.py \
      --config ml/config/production.yaml \
      --watch monitor/pcap
    ```
  
  - [ ] Start dashboard (separate terminal)
    ```bash
    streamlit run dashboard/app.py
    ```
  
  - [ ] Access dashboard
    - [ ] Open browser: http://localhost:8501
    - [ ] Verify dashboard loads

### 9. Docker Deployment (Alternative)

- [ ] **Option B: Docker Compose**
  
  - [ ] Build images
    ```bash
    docker-compose build
    ```
  
  - [ ] Start services
    ```bash
    docker-compose up -d
    ```
  
  - [ ] Check status
    ```bash
    docker-compose ps
    docker-compose logs -f
    ```
  
  - [ ] Access dashboard
    - [ ] Open browser: http://localhost:8501

## ✅ Verification

### 10. System Verification

- [ ] **Dashboard Check**
  - [ ] Dashboard accessible
  - [ ] All pages load
  - [ ] No errors in browser console

- [ ] **ML Pipeline Check**
  - [ ] Copy test PCAP to `monitor/pcap/`
  - [ ] Verify processing in logs
  - [ ] Check alert generated
  - [ ] Verify report created

- [ ] **Integration Check**
  - [ ] PCAP file detected
  - [ ] Features extracted
  - [ ] ML prediction made
  - [ ] Alert enriched
  - [ ] Dashboard updated

## ✅ Post-Deployment

### 11. Monitoring Setup

- [ ] Configure log rotation
  ```bash
  # Setup logrotate or similar
  ```

- [ ] Set up monitoring
  - [ ] Check disk space
  - [ ] Monitor CPU/memory
  - [ ] Track alert volume

- [ ] Configure backups
  - [ ] Model backups
  - [ ] Database backups
  - [ ] Report backups

### 12. Notifications (Optional)

- [ ] **Email Notifications**
  - [ ] Configure SMTP settings in config
  - [ ] Test email sending
  - [ ] Set recipients

- [ ] **Slack Notifications** (Optional)
  - [ ] Create Slack webhook
  - [ ] Add webhook URL to config
  - [ ] Test notification

## ✅ Documentation

### 13. Documentation Review

- [ ] Read README.md
- [ ] Review QUICK_REFERENCE.md
- [ ] Check PROJECT_SUMMARY.md
- [ ] Understand configuration options

## ✅ Security Hardening (Production)

### 14. Security Configuration

- [ ] **Access Control**
  - [ ] Enable dashboard authentication
  - [ ] Set API keys
  - [ ] Configure firewall rules

- [ ] **Data Protection**
  - [ ] Enable encryption for sensitive data
  - [ ] Secure database credentials
  - [ ] Protect PCAP files

- [ ] **Network Security**
  - [ ] Isolate Docker network
  - [ ] Configure TLS/SSL
  - [ ] Set up VPN (if needed)

## ✅ Maintenance Plan

### 15. Ongoing Maintenance

- [ ] **Daily**
  - [ ] Check dashboard for alerts
  - [ ] Review daily reports
  - [ ] Monitor system health

- [ ] **Weekly**
  - [ ] Review weekly reports
  - [ ] Check false positive rate
  - [ ] Analyze trends

- [ ] **Monthly**
  - [ ] Collect new training data
  - [ ] Retrain model
  - [ ] Update configuration
  - [ ] Review performance metrics

## 📋 Troubleshooting Checklist

If something doesn't work:

- [ ] Check Python version: `python --version`
- [ ] Check installed packages: `pip list`
- [ ] Check logs: `tail -f logs/ml_pipeline.log`
- [ ] Check Docker logs: `docker-compose logs -f`
- [ ] Verify file permissions: `ls -la monitor/pcap`
- [ ] Test network connectivity
- [ ] Review error messages
- [ ] Consult QUICK_REFERENCE.md

## 🎉 Completion

Once all checkboxes are checked:

✅ **System is fully installed and operational!**

Next steps:
1. Monitor system for first 24 hours
2. Fine-tune thresholds based on environment
3. Collect feedback from security team
4. Plan model retraining schedule

---

**Installation Date**: _______________  
**Installed By**: _______________  
**System Version**: 1.0.0  
**Environment**: Production / Development / Testing  

**Notes**:
_________________________________________________
_________________________________________________
_________________________________________________
