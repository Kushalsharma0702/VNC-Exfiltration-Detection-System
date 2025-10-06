#!/bin/bash
# Quick test script for VNC Exfiltration Detection System

set -e  # Exit on error

echo "=========================================="
echo "VNC Exfiltration Detection - Quick Test"
echo "=========================================="
echo ""

# Check if in correct directory
if [ ! -f "requirements.txt" ]; then
    echo "❌ Error: Run this script from the project root directory"
    exit 1
fi

# Step 1: Install dependencies
echo "Step 1: Installing dependencies..."
if command -v pip3 &> /dev/null; then
    pip3 install -r requirements.txt
else
    pip install -r requirements.txt
fi
echo "✓ Dependencies installed"
echo ""

# Step 2: Generate test data
echo "Step 2: Generating test data..."
python3 tests/generate_test_data.py
echo "✓ Test data generated"
echo ""

# Step 3: Run unit tests
echo "Step 3: Running unit tests..."
if command -v pytest &> /dev/null; then
    pytest tests/test_feature_extraction.py -v
    echo "✓ Unit tests passed"
else
    echo "⚠ pytest not found, skipping unit tests"
    echo "  Install with: pip install pytest"
fi
echo ""

# Step 4: Quick functional test
echo "Step 4: Running functional test..."
python3 tests/test_e2e.py
echo ""

# Step 5: Train test model
echo "Step 5: Training test model..."
mkdir -p ml/models
python3 ml/train_model.py \
    --data tests/data/training_data.csv \
    --model-type random_forest \
    --output ml/models/test_model.pkl
echo "✓ Model trained"
echo ""

# Step 6: Test inference
echo "Step 6: Testing inference..."
python3 -c "
from ml.inference_engine import RealtimeInferenceEngine

engine = RealtimeInferenceEngine(model_path='ml/models/test_model.pkl')
result = engine.analyze_session(pcap_path='tests/data/sample_benign.pcap')

print('✓ Inference test successful!')
print(f'  Prediction: {result[\"prediction\"]}')
print(f'  Confidence: {result[\"confidence\"]:.2%}')
print(f'  Risk Level: {result[\"risk_level\"]}')
"
echo ""

echo "=========================================="
echo "✓ All tests completed successfully!"
echo "=========================================="
echo ""
echo "System is ready to use. Next steps:"
echo "1. Collect real training data (labeled VNC PCAPs)"
echo "2. Train production model with real data"
echo "3. Start dashboard: streamlit run dashboard/app.py"
echo "4. See README.md for full documentation"
echo ""
