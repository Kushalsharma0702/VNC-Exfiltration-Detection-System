"""
Real-time Inference Engine
=========================

Real-time ML inference for VNC traffic monitoring.
Integrates with existing monitor system and provides predictions with explanations.
"""

import json
import os
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from queue import Queue
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from .feature_extractor import VNCFeatureExtractor
from .train_model import VNCExfiltrationDetector


class RealtimeInferenceEngine:
    """
    Real-time ML inference for VNC traffic monitoring.
    """

    def __init__(self, model_path: str, config: Optional[Dict] = None):
        """
        Load trained model and configuration.
        
        Args:
            model_path: Path to trained model file
            config: Configuration dictionary
        """
        self.model_path = model_path
        self.config = config or {}
        
        # Load model
        print(f"Loading model from {model_path}...")
        self.detector = VNCExfiltrationDetector()
        self.detector.load_model(model_path)
        
        # Configuration
        self.confidence_threshold = self.config.get('confidence_threshold', 0.7)
        self.risk_thresholds = self.config.get('risk_thresholds', {
            'critical': 0.95,
            'high': 0.85,
            'medium': 0.70,
            'low': 0.50,
        })
        
        # State
        self.alert_queue = Queue()
        self.prediction_history = deque(maxlen=1000)
        self.baseline_features = None
        
        print("Inference engine initialized")
    
    def analyze_session(self, pcap_path: Optional[str] = None, 
                       packets: Optional[list] = None) -> Dict:
        """
        Analyze a VNC session and return prediction.
        
        Args:
            pcap_path: Path to PCAP file
            packets: Or list of scapy packets
            
        Returns:
            dict: Analysis results including prediction, confidence, and explanation
        """
        start_time = time.time()
        
        # Extract features
        extractor = VNCFeatureExtractor(pcap_path=pcap_path, packets=packets)
        features = extractor.extract_features()
        
        if not features:
            return {
                'error': 'Failed to extract features',
                'timestamp': datetime.now(timezone.utc).isoformat(),
            }
        
        # Convert to DataFrame
        features_df = pd.DataFrame([features])
        
        # Remove non-numeric features for prediction
        numeric_features = features_df.select_dtypes(include=[np.number])
        
        # Ensure all required features are present
        missing_features = set(self.detector.feature_names) - set(numeric_features.columns)
        for feat in missing_features:
            numeric_features[feat] = 0
        
        # Reorder columns to match training
        numeric_features = numeric_features[self.detector.feature_names]
        
        # Predict
        try:
            labels, scores = self.detector.predict(numeric_features)
            prediction = 'exfiltration' if labels[0] == 1 else 'benign'
            confidence = float(scores[0])
            
            # Get risk level
            risk_assessment = self.get_risk_assessment(confidence, features)
            
            # Get explanation
            explanation = {}
            try:
                explanation = self.detector.explain_prediction(numeric_features)
            except Exception as e:
                print(f"Warning: Could not generate explanation: {e}")
            
            # Build result
            result = {
                'session_id': features.get('session_id', 'unknown'),
                'prediction': prediction,
                'confidence': confidence,
                'anomaly_score': confidence * 10,  # Scale to 0-10
                'risk_level': risk_assessment['risk_level'],
                'severity': risk_assessment['severity'],
                'features': features,
                'explanation': explanation,
                'primary_indicators': risk_assessment['primary_indicators'],
                'recommended_actions': risk_assessment['recommended_actions'],
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'processing_time_ms': (time.time() - start_time) * 1000,
            }
            
            # Store in history
            self.prediction_history.append(result)
            
            return result
            
        except Exception as e:
            return {
                'error': f'Prediction failed: {str(e)}',
                'features': features,
                'timestamp': datetime.now(timezone.utc).isoformat(),
            }
    
    def process_alert(self, alert_json: Dict) -> Dict:
        """
        Process existing alert from rule-based system.
        Adds ML predictions and enrichment.
        
        Args:
            alert_json: Alert dictionary from rule-based system
            
        Returns:
            dict: Enriched alert with ML analysis
        """
        pcap_path = alert_json.get('pcap_file')
        
        if not pcap_path or not os.path.exists(pcap_path):
            print(f"Warning: PCAP file not found: {pcap_path}")
            return alert_json
        
        # Run ML analysis
        ml_result = self.analyze_session(pcap_path=pcap_path)
        
        # Enrich alert
        alert_json['ml_prediction'] = ml_result.get('prediction')
        alert_json['ml_confidence'] = ml_result.get('confidence')
        alert_json['ml_anomaly_score'] = ml_result.get('anomaly_score')
        alert_json['ml_risk_level'] = ml_result.get('risk_level')
        alert_json['ml_explanation'] = ml_result.get('explanation', {})
        alert_json['ml_primary_indicators'] = ml_result.get('primary_indicators', [])
        alert_json['ml_recommended_actions'] = ml_result.get('recommended_actions', [])
        
        # Decision fusion
        rule_based_triggered = True  # Alert already exists
        ml_triggered = ml_result.get('prediction') == 'exfiltration'
        
        if rule_based_triggered and ml_triggered:
            alert_json['confidence_level'] = 'high'
            alert_json['fusion_result'] = 'both_systems_agree'
        elif rule_based_triggered and not ml_triggered:
            alert_json['confidence_level'] = 'medium'
            alert_json['fusion_result'] = 'rule_based_only'
        elif not rule_based_triggered and ml_triggered:
            alert_json['confidence_level'] = 'medium'
            alert_json['fusion_result'] = 'ml_only'
        else:
            alert_json['confidence_level'] = 'low'
            alert_json['fusion_result'] = 'neither_triggered'
        
        return alert_json
    
    def run_continuous_monitoring(self, pcap_dir: str, check_interval: int = 5):
        """
        Monitor directory for new PCAP files and analyze them.
        
        Args:
            pcap_dir: Directory to monitor
            check_interval: Seconds between checks
        """
        print(f"Starting continuous monitoring of {pcap_dir}")
        print(f"Check interval: {check_interval} seconds")
        
        processed_files = set()
        
        try:
            while True:
                # List PCAP files
                pcap_files = list(Path(pcap_dir).glob('*.pcap'))
                
                for pcap_file in pcap_files:
                    pcap_path = str(pcap_file)
                    
                    if pcap_path in processed_files:
                        continue
                    
                    print(f"\nProcessing {pcap_file.name}...")
                    
                    # Analyze
                    result = self.analyze_session(pcap_path=pcap_path)
                    
                    # Print summary
                    if 'error' not in result:
                        print(f"  Prediction: {result['prediction']}")
                        print(f"  Confidence: {result['confidence']:.2%}")
                        print(f"  Risk Level: {result['risk_level']}")
                        
                        # Generate alert if high risk
                        if result['risk_level'] in ['high', 'critical']:
                            self.alert_queue.put(result)
                            print(f"  ⚠️  ALERT GENERATED")
                    else:
                        print(f"  Error: {result['error']}")
                    
                    processed_files.add(pcap_path)
                
                time.sleep(check_interval)
                
        except KeyboardInterrupt:
            print("\nStopping continuous monitoring")
    
    def batch_analyze(self, pcap_files: List[str]) -> pd.DataFrame:
        """
        Analyze multiple sessions in batch.
        
        Args:
            pcap_files: List of PCAP file paths
            
        Returns:
            pd.DataFrame: Results for all sessions
        """
        results = []
        
        for i, pcap_file in enumerate(pcap_files, 1):
            print(f"Processing {i}/{len(pcap_files)}: {pcap_file}")
            
            result = self.analyze_session(pcap_path=pcap_file)
            
            if 'error' not in result:
                results.append({
                    'pcap_file': pcap_file,
                    'session_id': result['session_id'],
                    'prediction': result['prediction'],
                    'confidence': result['confidence'],
                    'anomaly_score': result['anomaly_score'],
                    'risk_level': result['risk_level'],
                    'processing_time_ms': result['processing_time_ms'],
                })
        
        return pd.DataFrame(results)
    
    def get_risk_assessment(self, anomaly_score: float, features: Dict) -> Dict:
        """
        Assess risk level based on ML score and heuristics.
        
        Args:
            anomaly_score: Anomaly score from model (0-1)
            features: Extracted features
            
        Returns:
            dict: Risk assessment
        """
        # Determine risk level from threshold
        if anomaly_score >= self.risk_thresholds['critical']:
            risk_level = 'critical'
            severity = 10
        elif anomaly_score >= self.risk_thresholds['high']:
            risk_level = 'high'
            severity = 8
        elif anomaly_score >= self.risk_thresholds['medium']:
            risk_level = 'medium'
            severity = 5
        else:
            risk_level = 'low'
            severity = 2
        
        # Identify primary indicators
        primary_indicators = []
        
        # High data volume
        total_bytes = features.get('total_bytes', 0)
        if total_bytes > 1_000_000:  # > 1MB
            primary_indicators.append(f'Large data transfer ({total_bytes:,} bytes)')
        
        # High entropy
        entropy = features.get('payload_entropy', 0)
        if entropy > 7.5:
            primary_indicators.append(f'High payload entropy ({entropy:.2f})')
        
        # Off-hours activity
        if not features.get('is_business_hours', True):
            primary_indicators.append('Off-hours activity')
        
        # Asymmetric traffic
        symmetry = features.get('connection_symmetry', 1.0)
        if symmetry < 0.3:
            primary_indicators.append(f'Asymmetric traffic (symmetry: {symmetry:.2f})')
        
        # Burst patterns
        burst_count = features.get('burst_count', 0)
        if burst_count > 5:
            primary_indicators.append(f'Multiple data bursts ({burst_count})')
        
        # Large file transfers
        if features.get('large_transfer_detected', False):
            primary_indicators.append('Large file transfer detected')
        
        # Recommended actions
        recommended_actions = []
        
        if risk_level in ['critical', 'high']:
            recommended_actions.extend([
                'Review PCAP file for sensitive data patterns',
                'Investigate source IP activity history',
                'Check VNC server logs for unauthorized access',
                'Consider temporarily blocking source IP',
                'Audit VNC server file transfer settings',
            ])
        elif risk_level == 'medium':
            recommended_actions.extend([
                'Monitor source IP for continued suspicious activity',
                'Review PCAP file',
                'Verify if activity is legitimate user behavior',
            ])
        else:
            recommended_actions.append('Continue monitoring')
        
        return {
            'risk_level': risk_level,
            'severity': severity,
            'primary_indicators': primary_indicators,
            'recommended_actions': recommended_actions,
        }
    
    def update_baseline(self, features: pd.DataFrame):
        """
        Update normal behavior baseline (online learning).
        
        Args:
            features: Features from benign sessions
        """
        if self.baseline_features is None:
            self.baseline_features = features
        else:
            self.baseline_features = pd.concat([self.baseline_features, features], ignore_index=True)
        
        # Keep only recent data (last 1000 sessions)
        if len(self.baseline_features) > 1000:
            self.baseline_features = self.baseline_features.tail(1000)
        
        print(f"Baseline updated: {len(self.baseline_features)} sessions")
    
    def get_statistics(self) -> Dict:
        """Get inference engine statistics."""
        if not self.prediction_history:
            return {}
        
        predictions = [p.get('prediction') for p in self.prediction_history]
        confidences = [p.get('confidence', 0) for p in self.prediction_history]
        risk_levels = [p.get('risk_level') for p in self.prediction_history]
        
        return {
            'total_predictions': len(self.prediction_history),
            'exfiltration_count': predictions.count('exfiltration'),
            'benign_count': predictions.count('benign'),
            'avg_confidence': np.mean(confidences),
            'risk_distribution': {
                'critical': risk_levels.count('critical'),
                'high': risk_levels.count('high'),
                'medium': risk_levels.count('medium'),
                'low': risk_levels.count('low'),
            },
        }


def main():
    """Example usage of inference engine."""
    import argparse
    
    parser = argparse.ArgumentParser(description='VNC Exfiltration Detection - Inference Engine')
    parser.add_argument('--model', required=True, help='Path to trained model')
    parser.add_argument('--pcap', help='Single PCAP file to analyze')
    parser.add_argument('--watch', help='Directory to monitor continuously')
    parser.add_argument('--batch', help='Directory with PCAP files for batch analysis')
    parser.add_argument('--config', help='Configuration file (JSON)')
    
    args = parser.parse_args()
    
    # Load config
    config = {}
    if args.config and os.path.exists(args.config):
        with open(args.config, 'r') as f:
            config = json.load(f)
    
    # Initialize engine
    engine = RealtimeInferenceEngine(model_path=args.model, config=config)
    
    if args.pcap:
        # Single file analysis
        print(f"\nAnalyzing {args.pcap}...")
        result = engine.analyze_session(pcap_path=args.pcap)
        print(json.dumps(result, indent=2, default=str))
        
    elif args.watch:
        # Continuous monitoring
        engine.run_continuous_monitoring(pcap_dir=args.watch)
        
    elif args.batch:
        # Batch analysis
        pcap_files = list(Path(args.batch).glob('*.pcap'))
        print(f"\nBatch analyzing {len(pcap_files)} files...")
        
        results_df = engine.batch_analyze([str(f) for f in pcap_files])
        
        print("\nResults:")
        print(results_df.to_string(index=False))
        
        # Save results
        output_file = 'batch_analysis_results.csv'
        results_df.to_csv(output_file, index=False)
        print(f"\nResults saved to {output_file}")
        
        # Statistics
        print("\nStatistics:")
        stats = engine.get_statistics()
        print(json.dumps(stats, indent=2))
    
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
