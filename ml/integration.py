"""
ML Monitor Integration
=====================

Integrate ML pipeline with existing rule-based monitor.
"""

import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, Optional

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from .feature_extractor import VNCFeatureExtractor
from .inference_engine import RealtimeInferenceEngine
from .auto_reporter import AutoReporter


class MLMonitorIntegration:
    """Integrate ML pipeline with existing rule-based monitor."""

    def __init__(self, config_path: str):
        """
        Initialize integration.
        
        Args:
            config_path: Path to configuration file
        """
        self.config = self._load_config(config_path)
        
        # Initialize components
        model_path = self.config.get('ml_pipeline', {}).get('model_path', 'ml/models/vnc_detector_v1.pkl')
        
        self.inference_engine = RealtimeInferenceEngine(
            model_path=model_path,
            config=self.config.get('ml_pipeline', {})
        )
        
        self.reporter = AutoReporter(config=self.config.get('reporting', {}))
        
        print("ML Monitor Integration initialized")
    
    def _load_config(self, config_path: str) -> Dict:
        """Load configuration file."""
        if not os.path.exists(config_path):
            print(f"Warning: Config file not found: {config_path}")
            return {}
        
        with open(config_path, 'r') as f:
            if config_path.endswith('.json'):
                config = json.load(f)
            elif config_path.endswith('.yaml') or config_path.endswith('.yml'):
                try:
                    import yaml
                    config = yaml.safe_load(f)
                except ImportError:
                    print("PyYAML not installed. Using default config.")
                    config = {}
            else:
                config = {}
        
        return config
    
    def process_pcap_file(self, pcap_path: str) -> Dict:
        """
        Complete ML processing pipeline for a PCAP file.
        
        Args:
            pcap_path: Path to PCAP file
            
        Returns:
            dict: Processing results
        """
        start_time = time.time()
        
        print(f"\nProcessing: {pcap_path}")
        
        # Extract features
        print("  Extracting features...")
        extractor = VNCFeatureExtractor(pcap_path=pcap_path)
        features = extractor.extract_features()
        
        if not features:
            print("  Error: Could not extract features")
            return {'error': 'Feature extraction failed'}
        
        # ML inference
        print("  Running ML inference...")
        ml_result = self.inference_engine.analyze_session(pcap_path=pcap_path)
        
        # Check if high-risk
        risk_level = ml_result.get('risk_level', 'low')
        
        if risk_level in ['high', 'critical']:
            print(f"  ⚠️  HIGH RISK DETECTED: {risk_level}")
            
            # Load corresponding alert data if it exists
            alert_data = self._load_corresponding_alert(pcap_path)
            
            if not alert_data:
                # Create alert from ML result
                alert_data = {
                    'alert_id': f"ml_alert_{int(time.time())}",
                    'src_ip': features.get('session_id', '').split('->')[0].split(':')[0] if '->' in features.get('session_id', '') else 'unknown',
                    'dst_ip': features.get('session_id', '').split('->')[1].split(':')[0] if '->' in features.get('session_id', '') else 'unknown',
                    'bytes_sent': features.get('total_bytes', 0),
                    'pcap_file': pcap_path,
                    'timestamp': ml_result.get('timestamp'),
                    'severity': risk_level,
                }
            
            # Generate incident report
            print("  Generating incident report...")
            incident_report = self.reporter.generate_incident_report(
                alert=alert_data,
                ml_result=ml_result
            )
            
            # Send notifications
            if self.config.get('notifications', {}).get('enabled', False):
                self._send_notifications(incident_report)
        
        processing_time = time.time() - start_time
        
        print(f"  Prediction: {ml_result.get('prediction')}")
        print(f"  Confidence: {ml_result.get('confidence', 0):.2%}")
        print(f"  Risk Level: {risk_level}")
        print(f"  Processing time: {processing_time:.2f}s")
        
        return {
            'pcap_file': pcap_path,
            'features': features,
            'ml_result': ml_result,
            'processing_time': processing_time,
        }
    
    def watch_directory(self, pcap_dir: str):
        """
        Watch directory for new PCAP files and process them.
        
        Args:
            pcap_dir: Directory to monitor
        """
        class PcapHandler(FileSystemEventHandler):
            def __init__(self, integration):
                self.integration = integration
                self.processed = set()
            
            def on_created(self, event):
                if event.is_directory:
                    return
                
                if event.src_path.endswith('.pcap'):
                    # Wait a bit to ensure file is fully written
                    time.sleep(1)
                    
                    if event.src_path not in self.processed:
                        print(f"\n📁 New PCAP detected: {event.src_path}")
                        self.integration.process_pcap_file(event.src_path)
                        self.processed.add(event.src_path)
        
        observer = Observer()
        handler = PcapHandler(self)
        observer.schedule(handler, pcap_dir, recursive=False)
        observer.start()
        
        print(f"\n👀 Watching {pcap_dir} for new PCAP files...")
        print("Press Ctrl+C to stop\n")
        
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nStopping...")
            observer.stop()
        
        observer.join()
    
    def process_existing_pcaps(self, pcap_dir: str):
        """
        Process all existing PCAP files in directory.
        
        Args:
            pcap_dir: Directory containing PCAP files
        """
        pcap_files = list(Path(pcap_dir).glob('*.pcap'))
        
        print(f"Found {len(pcap_files)} PCAP files to process")
        
        results = []
        for i, pcap_file in enumerate(pcap_files, 1):
            print(f"\n[{i}/{len(pcap_files)}]", end=' ')
            result = self.process_pcap_file(str(pcap_file))
            results.append(result)
        
        # Summary
        print("\n" + "="*60)
        print("PROCESSING SUMMARY")
        print("="*60)
        
        exfil_count = sum(1 for r in results if r.get('ml_result', {}).get('prediction') == 'exfiltration')
        benign_count = sum(1 for r in results if r.get('ml_result', {}).get('prediction') == 'benign')
        
        print(f"Total processed: {len(results)}")
        print(f"Exfiltration detected: {exfil_count}")
        print(f"Benign: {benign_count}")
        print(f"Average processing time: {sum(r.get('processing_time', 0) for r in results) / len(results):.2f}s")
    
    def _load_corresponding_alert(self, pcap_path: str) -> Optional[Dict]:
        """Load alert JSON corresponding to PCAP file."""
        alert_dir = Path(pcap_path).parent.parent / 'alerts'
        pcap_name = Path(pcap_path).stem
        alert_file = alert_dir / f"{pcap_name}_alert.json"
        
        if alert_file.exists():
            with open(alert_file, 'r') as f:
                return json.load(f)
        
        return None
    
    def _send_notifications(self, report: Dict):
        """Send notifications via configured channels."""
        print("  📧 Sending notifications...")
        
        # Email
        if 'email' in self.config.get('notifications', {}).get('channels', []):
            self._send_email_notification(report)
        
        # Slack
        if 'slack' in self.config.get('notifications', {}).get('channels', []):
            self._send_slack_notification(report)
    
    def _send_email_notification(self, report: Dict):
        """Send email notification."""
        # TODO: Implement email sending
        print("    Email notification (not implemented)")
    
    def _send_slack_notification(self, report: Dict):
        """Send Slack notification."""
        # TODO: Implement Slack webhook
        print("    Slack notification (not implemented)")


def main():
    """Main entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(description='ML Monitor Integration')
    parser.add_argument('--config', default='ml/config/production.yaml', help='Config file path')
    parser.add_argument('--watch', help='Directory to watch for new PCAPs')
    parser.add_argument('--process', help='Directory with PCAPs to process')
    parser.add_argument('--pcap', help='Single PCAP file to process')
    
    args = parser.parse_args()
    
    # Initialize integration
    integration = MLMonitorIntegration(config_path=args.config)
    
    if args.pcap:
        # Single file
        integration.process_pcap_file(args.pcap)
        
    elif args.process:
        # Batch process
        integration.process_existing_pcaps(args.process)
        
    elif args.watch:
        # Watch mode
        integration.watch_directory(args.watch)
        
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
