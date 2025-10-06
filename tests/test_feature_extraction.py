"""
Test Feature Extraction
=======================

Unit tests for VNCFeatureExtractor.
"""

import pytest
import numpy as np
from scapy.all import IP, TCP, Raw

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from ml.feature_extractor import VNCFeatureExtractor


def create_sample_packets(count=10, payload_size=100):
    """Create sample packets for testing."""
    packets = []
    
    for i in range(count):
        pkt = IP(src="192.168.1.10", dst="172.25.0.10") / \
              TCP(sport=45678, dport=5900) / \
              Raw(load=b"X" * payload_size)
        
        # Set timestamp
        pkt.time = 1000.0 + i * 0.1
        
        packets.append(pkt)
    
    return packets


def test_feature_extraction_basic():
    """Test basic feature extraction."""
    packets = create_sample_packets(count=10, payload_size=100)
    
    extractor = VNCFeatureExtractor(packets=packets)
    features = extractor.extract_features()
    
    # Check essential features exist
    assert 'total_bytes' in features
    assert 'packets_total' in features
    assert 'duration_seconds' in features
    
    # Check values
    assert features['packets_total'] == 10
    assert features['total_bytes'] > 0
    assert features['duration_seconds'] > 0


def test_entropy_calculation():
    """Test payload entropy calculation."""
    extractor = VNCFeatureExtractor()
    
    # Low entropy (repeated bytes)
    low_entropy_data = b"A" * 1000
    low_entropy = extractor.calculate_entropy(low_entropy_data)
    assert low_entropy < 2.0, f"Expected low entropy < 2.0, got {low_entropy}"
    
    # High entropy (random bytes)
    import os
    high_entropy_data = os.urandom(1000)
    high_entropy = extractor.calculate_entropy(high_entropy_data)
    assert high_entropy > 6.0, f"Expected high entropy > 6.0, got {high_entropy}"


def test_burst_detection():
    """Test burst pattern detection."""
    # Create timestamps with bursts
    timestamps = [0.0, 0.1, 0.2, 0.3,  # Burst 1
                  2.0, 2.1, 2.2,        # Burst 2 (after gap)
                  5.0, 5.1]             # Burst 3 (after gap)
    
    extractor = VNCFeatureExtractor()
    bursts = extractor.detect_bursts(timestamps, threshold=0.5)
    
    assert bursts['burst_count'] > 0
    assert 'max_burst_duration' in bursts
    assert 'avg_burst_duration' in bursts


def test_feature_completeness():
    """Ensure all required features are extracted."""
    packets = create_sample_packets(count=20, payload_size=200)
    
    extractor = VNCFeatureExtractor(packets=packets)
    features = extractor.extract_features()
    
    required_features = [
        'duration_seconds',
        'total_bytes',
        'packets_total',
        'payload_entropy',
        'inter_arrival_time_mean',
        'packet_rate',
        'connection_symmetry',
        'burst_count',
    ]
    
    for feature in required_features:
        assert feature in features, f"Missing feature: {feature}"


def test_empty_packets():
    """Test handling of empty packet list."""
    extractor = VNCFeatureExtractor(packets=[])
    features = extractor.extract_features()
    
    assert features == {}


def test_to_dataframe():
    """Test conversion to pandas DataFrame."""
    packets = create_sample_packets(count=5)
    
    extractor = VNCFeatureExtractor(packets=packets)
    df = extractor.to_dataframe()
    
    assert len(df) == 1  # Single row
    assert 'total_bytes' in df.columns
    assert 'packets_total' in df.columns


def test_session_id_generation():
    """Test session ID generation."""
    packets = create_sample_packets(count=5)
    
    extractor = VNCFeatureExtractor(packets=packets)
    features = extractor.extract_features()
    
    assert 'session_id' in features
    assert '->' in features['session_id']
    assert '192.168.1.10' in features['session_id']


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
