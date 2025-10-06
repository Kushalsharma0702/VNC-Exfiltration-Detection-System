#!/bin/bash
# Start Real-Time VNC Monitoring System
# This script starts both the monitor and the dashboard

set -e

PROJECT_DIR="/home/cyberdude/Documents/Projects/SIH-2"
cd "$PROJECT_DIR"

echo "=========================================="
echo "🚀 VNC EXFILTRATION DETECTION SYSTEM"
echo "=========================================="
echo ""

# Function to cleanup on exit
cleanup() {
    echo ""
    echo "🛑 Shutting down..."
    pkill -P $$ || true
    exit 0
}

trap cleanup INT TERM

# Check if model exists
if [ ! -f "ml/models/test_model.pkl" ]; then
    echo "⚠️  Model not found. Training now..."
    python3 ml/train_model.py \
        --data tests/data/training_data.csv \
        --model-type random_forest \
        --output ml/models/test_model.pkl
    echo "✓ Model trained!"
    echo ""
fi

# Clear old alerts (optional)
read -p "Clear old alerts? (y/N): " clear_alerts
if [ "$clear_alerts" = "y" ] || [ "$clear_alerts" = "Y" ]; then
    rm -f monitor/alerts/*.json
    echo "✓ Old alerts cleared"
fi

echo ""
echo "Starting services..."
echo ""

# Start dashboard in background
echo "📊 Starting dashboard on http://localhost:8501..."
streamlit run dashboard/enhanced_app.py \
    --server.port 8501 \
    --server.headless true \
    > /tmp/dashboard.log 2>&1 &

DASHBOARD_PID=$!
sleep 3

# Check if dashboard started
if ps -p $DASHBOARD_PID > /dev/null; then
    echo "✓ Dashboard running (PID: $DASHBOARD_PID)"
else
    echo "✗ Dashboard failed to start. Check /tmp/dashboard.log"
    exit 1
fi

echo ""
echo "🔍 Starting real-time monitor..."
echo ""
echo "=========================================="
echo "SYSTEM READY!"
echo "=========================================="
echo "Dashboard: http://localhost:8501"
echo "Monitor: Running in foreground"
echo ""
echo "Press Ctrl+C to stop both services"
echo "=========================================="
echo ""

# Start monitor in foreground (this runs until Ctrl+C)
python3 real_time_monitor.py --interval 5 --normal-prob 0.5

# Cleanup when monitor exits
cleanup
