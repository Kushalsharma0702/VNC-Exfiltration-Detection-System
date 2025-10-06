#!/usr/bin/env python3
"""
Real-Time VNC Traffic Monitor and Analyzer
Simulates live network monitoring with ML-based detection
"""

import sys
import time
import json
import random
from pathlib import Path
from datetime import datetime
import signal

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

from ml.feature_extractor import VNCFeatureExtractor
from ml.inference_engine import RealtimeInferenceEngine
from scapy.all import IP, TCP, Raw
import numpy as np

# Configuration
MONITOR_DIR = Path("monitor")
ALERTS_DIR = MONITOR_DIR / "alerts"
PCAP_DIR = MONITOR_DIR / "pcap"
MODEL_PATH = Path("ml/models/test_model.pkl")

# Create directories
ALERTS_DIR.mkdir(parents=True, exist_ok=True)
PCAP_DIR.mkdir(parents=True, exist_ok=True)

# Global flag for graceful shutdown
running = True

def signal_handler(sig, frame):
    global running
    print("\n\n⚠️  Stopping monitor...")
    running = False

signal.signal(signal.SIGINT, signal_handler)


class RealTimeVNCMonitor:
    """Simulates real-time VNC traffic monitoring with ML detection"""
    
    def __init__(self, model_path):
        self.model_path = model_path
        self.session_counter = 1000
        
        # Load ML model if available
        try:
            self.inference_engine = RealtimeInferenceEngine(model_path=str(model_path))
            print(f"✓ ML model loaded: {model_path}")
        except Exception as e:
            print(f"⚠️  Could not load model: {e}")
            self.inference_engine = None
        
        # Simulated network environment
        self.local_ips = ["192.168.1.10", "192.168.1.25", "192.168.1.50", "192.168.1.75", "192.168.1.100"]
        self.vnc_server = "172.25.0.10"
        self.vnc_port = 5900
        
        # Traffic patterns for simulation
        self.normal_pattern = {
            'packet_count': (10, 50),
            'packet_size': (100, 800),
            'entropy': (2.5, 5.5),
            'interval': (0.1, 0.5),
            'bursts': (0, 2)
        }
        
        self.suspicious_pattern = {
            'packet_count': (50, 200),
            'packet_size': (800, 1400),
            'entropy': (6.5, 7.8),
            'interval': (0.001, 0.05),
            'bursts': (5, 15)
        }
        
        self.attack_pattern = {
            'packet_count': (100, 300),
            'packet_size': (1000, 1500),
            'entropy': (7.5, 8.0),
            'interval': (0.001, 0.01),
            'bursts': (10, 25)
        }
    
    def generate_vnc_packets(self, pattern_type='normal', source_ip=None):
        """Generate synthetic VNC traffic packets"""
        
        if source_ip is None:
            source_ip = random.choice(self.local_ips)
        
        # Select pattern
        if pattern_type == 'attack':
            pattern = self.attack_pattern
        elif pattern_type == 'suspicious':
            pattern = self.suspicious_pattern
        else:
            pattern = self.normal_pattern
        
        # Generate packets
        num_packets = random.randint(*pattern['packet_count'])
        packets = []
        current_time = time.time()
        
        for i in range(num_packets):
            # Packet size
            size = random.randint(*pattern['packet_size'])
            
            # Generate payload with specific entropy
            target_entropy = random.uniform(*pattern['entropy'])
            if target_entropy > 7:
                # High entropy - random data (encrypted/compressed)
                payload = np.random.bytes(size)
            elif target_entropy > 5:
                # Medium entropy - mixed data
                payload = bytes([random.randint(0, 255) for _ in range(size//2)])
                payload += b"VNC_DATA" * (size//16)
            else:
                # Low entropy - repetitive data (normal VNC)
                payload = b"VNC_SCREEN_UPDATE" * (size//20) + b"\x00" * (size % 20)
            
            # Create packet
            pkt = IP(src=source_ip, dst=self.vnc_server) / \
                  TCP(sport=random.randint(45000, 50000), dport=self.vnc_port) / \
                  Raw(load=payload[:size])
            
            # Add timestamp
            pkt.time = current_time + i * random.uniform(*pattern['interval'])
            packets.append(pkt)
        
        return packets, source_ip
    
    def analyze_session(self, packets, source_ip):
        """Analyze packet session with ML model"""
        
        session_id = f"session_{self.session_counter:04d}"
        self.session_counter += 1
        
        # Extract features
        extractor = VNCFeatureExtractor(packets=packets)
        features = extractor.extract_features()
        
        # Add session info
        features['session_id'] = session_id
        features['source_ip'] = source_ip
        features['dest_ip'] = self.vnc_server
        features['dest_port'] = self.vnc_port
        features['timestamp'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # ML prediction
        if self.inference_engine:
            try:
                result = self.inference_engine.analyze_session(packets=packets)
                features['ml_prediction'] = result['prediction']
                features['ml_confidence'] = result['confidence']
                features['risk_level'] = result['risk_level']
                features['anomaly_score'] = result.get('anomaly_score', 0)
                features['primary_indicators'] = result.get('primary_indicators', [])
            except Exception as e:
                print(f"⚠️  ML prediction failed: {e}")
                features['ml_prediction'] = 0
                features['ml_confidence'] = 0.5
                features['risk_level'] = 'unknown'
        else:
            # Fallback: Rule-based detection
            features['ml_prediction'] = 1 if features['payload_entropy'] > 6.5 else 0
            features['ml_confidence'] = 0.75 if features['payload_entropy'] > 6.5 else 0.25
            features['risk_level'] = self._assess_risk_manual(features)
            features['anomaly_score'] = -0.5
            features['primary_indicators'] = self._get_indicators(features)
        
        # Determine alert type
        features['alert_type'] = self._determine_alert_type(features)
        features['severity'] = features['risk_level']
        features['description'] = f"VNC session from {source_ip} - {features['alert_type']}"
        
        return features
    
    def _assess_risk_manual(self, features):
        """Manual risk assessment when ML model unavailable"""
        score = 0
        
        # High entropy
        if features['payload_entropy'] > 7:
            score += 3
        elif features['payload_entropy'] > 6.5:
            score += 2
        
        # Large transfer
        if features['total_bytes'] > 10_000_000:
            score += 2
        elif features['total_bytes'] > 5_000_000:
            score += 1
        
        # High burst count
        if features['burst_count'] > 10:
            score += 2
        elif features['burst_count'] > 5:
            score += 1
        
        # Off hours
        hour = datetime.now().hour
        if hour < 6 or hour > 22:
            score += 2
        
        # Map score to risk level
        if score >= 7:
            return 'critical'
        elif score >= 5:
            return 'high'
        elif score >= 3:
            return 'medium'
        else:
            return 'low'
    
    def _get_indicators(self, features):
        """Get risk indicators"""
        indicators = []
        
        if features['payload_entropy'] > 6.5:
            indicators.append(f"High entropy detected ({features['payload_entropy']:.2f})")
        
        if features['total_bytes'] > 10_000_000:
            indicators.append(f"Large data transfer ({features['total_bytes']:,} bytes)")
        
        if features['burst_count'] > 5:
            indicators.append(f"Multiple burst patterns ({features['burst_count']})")
        
        hour = datetime.now().hour
        if hour < 6 or hour > 22:
            indicators.append("Off-hours activity")
        
        if features['connection_symmetry'] < 0.3:
            indicators.append("Asymmetric traffic pattern")
        
        return indicators
    
    def _determine_alert_type(self, features):
        """Determine the type of alert"""
        if features['payload_entropy'] > 6.5:
            return "high_entropy"
        elif features['total_bytes'] > 10_000_000:
            return "large_transfer"
        elif features['burst_count'] > 5:
            return "burst_detected"
        else:
            hour = datetime.now().hour
            if hour < 6 or hour > 22:
                return "off_hours"
            return "normal_activity"
    
    def save_alert(self, features):
        """Save alert to JSON file"""
        session_id = features['session_id']
        alert_file = ALERTS_DIR / f"{session_id}.json"
        
        with open(alert_file, 'w') as f:
            json.dump(features, f, indent=2)
        
        return alert_file
    
    def print_alert(self, features):
        """Print alert to console"""
        risk = features['risk_level'].upper()
        confidence = features['ml_confidence'] * 100
        
        # Color codes
        colors = {
            'critical': '\033[91m',  # Red
            'high': '\033[93m',      # Yellow
            'medium': '\033[94m',    # Blue
            'low': '\033[92m',       # Green
            'unknown': '\033[90m'    # Gray
        }
        reset = '\033[0m'
        
        color = colors.get(features['risk_level'], reset)
        
        print(f"\n{color}{'='*80}{reset}")
        print(f"{color}🚨 ALERT: {features['session_id']}{reset}")
        print(f"{color}{'='*80}{reset}")
        print(f"  🕐 Time: {features['timestamp']}")
        print(f"  📡 Source IP: {features['source_ip']} → {features['dest_ip']}:{features['dest_port']}")
        print(f"  🎯 Risk Level: {risk} ({confidence:.1f}% confidence)")
        print(f"  📊 Total Bytes: {features['total_bytes']:,}")
        print(f"  ⏱️  Duration: {features['duration_seconds']:.2f}s")
        print(f"  🔐 Entropy: {features['payload_entropy']:.2f}")
        print(f"  💥 Bursts: {features['burst_count']}")
        
        if features['primary_indicators']:
            print(f"  ⚠️  Indicators:")
            for indicator in features['primary_indicators']:
                print(f"     • {indicator}")
        
        print(f"{color}{'='*80}{reset}\n")
    
    def run(self, interval=10, normal_prob=0.6):
        """Run real-time monitoring"""
        
        print("\n" + "="*80)
        print("🔍 VNC REAL-TIME TRAFFIC MONITOR")
        print("="*80)
        print(f"📁 Alerts Directory: {ALERTS_DIR.absolute()}")
        print(f"🤖 ML Model: {'Loaded' if self.inference_engine else 'Not Available (Rule-based)'}")
        print(f"⏱️  Scan Interval: {interval} seconds")
        print(f"📊 Normal Traffic Probability: {normal_prob*100:.0f}%")
        print("="*80)
        print("\n⌨️  Press Ctrl+C to stop monitoring\n")
        
        global running
        
        try:
            while running:
                # Randomly select traffic pattern
                rand = random.random()
                
                if rand < normal_prob:
                    pattern = 'normal'
                    label = "✅ NORMAL"
                elif rand < normal_prob + 0.25:
                    pattern = 'suspicious'
                    label = "⚠️  SUSPICIOUS"
                else:
                    pattern = 'attack'
                    label = "🚨 ATTACK"
                
                # Generate traffic
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Capturing VNC traffic... ({label})")
                packets, source_ip = self.generate_vnc_packets(pattern)
                
                # Analyze
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Analyzing {len(packets)} packets...")
                features = self.analyze_session(packets, source_ip)
                
                # Save alert
                alert_file = self.save_alert(features)
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Alert saved: {alert_file.name}")
                
                # Print if high risk
                if features['risk_level'] in ['critical', 'high']:
                    self.print_alert(features)
                else:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] Risk: {features['risk_level'].upper()} - {features['ml_confidence']*100:.1f}% confidence\n")
                
                # Wait for next scan
                if running:
                    time.sleep(interval)
        
        except KeyboardInterrupt:
            print("\n⚠️  Monitoring stopped by user")
        
        print("\n" + "="*80)
        print(f"✓ Monitoring session complete")
        print(f"📊 Total alerts: {self.session_counter - 1000}")
        print(f"📁 Alerts saved to: {ALERTS_DIR.absolute()}")
        print("="*80 + "\n")


def main():
    """Main entry point"""
    
    # Check if model exists
    if not MODEL_PATH.exists():
        print(f"⚠️  Model not found: {MODEL_PATH}")
        print("   Training a quick model with test data...")
        
        # Train a quick model
        import subprocess
        result = subprocess.run([
            'python3', 'ml/train_model.py',
            '--data', 'tests/data/training_data.csv',
            '--model-type', 'random_forest',
            '--output', str(MODEL_PATH)
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            print("   ✓ Model trained successfully!")
        else:
            print("   ⚠️  Model training failed, will use rule-based detection")
    
    # Create monitor
    monitor = RealTimeVNCMonitor(model_path=MODEL_PATH)
    
    # Parse arguments
    import argparse
    parser = argparse.ArgumentParser(description='Real-time VNC traffic monitor')
    parser.add_argument('--interval', type=int, default=10, help='Scan interval in seconds (default: 10)')
    parser.add_argument('--normal-prob', type=float, default=0.6, help='Probability of normal traffic (default: 0.6)')
    args = parser.parse_args()
    
    # Run monitoring
    monitor.run(interval=args.interval, normal_prob=args.normal_prob)


if __name__ == "__main__":
    main()
