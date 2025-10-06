"""
VNC Feature Extractor
====================

Extract behavioral features from VNC PCAP files for machine learning analysis.

Features extracted:
- Temporal: duration, packet timing, time of day
- Volume: bytes transferred, packet counts, rates
- Protocol-specific: VNC handshakes, screen updates, encoding
- Statistical: entropy, distributions, symmetry
- Behavioral: bursts, idle periods, connection patterns
"""

import json
import os
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Union

import numpy as np
import pandas as pd
from scapy.all import TCP, IP, Raw, rdpcap
from scipy import stats
from scipy.stats import entropy as scipy_entropy


class VNCFeatureExtractor:
    """
    Extract behavioral features from VNC PCAP files or live packet streams.
    """

    def __init__(self, pcap_path: Optional[str] = None, packets: Optional[list] = None):
        """
        Initialize with either PCAP file path or list of scapy packets.
        
        Args:
            pcap_path: Path to PCAP file
            packets: List of scapy packets
        """
        self.pcap_path = pcap_path
        
        if pcap_path and os.path.exists(pcap_path):
            self.packets = rdpcap(pcap_path)
        elif packets:
            self.packets = packets
        else:
            self.packets = []
        
        self.features = {}
        self.vnc_port = 5900  # Default VNC port
        
    def extract_features(self) -> Dict:
        """
        Extract all features and return as dictionary.
        
        Returns:
            dict: Feature dictionary with keys matching feature names
        """
        if not self.packets:
            return {}
        
        # Extract different feature categories
        temporal_features = self.extract_temporal_features()
        volume_features = self.extract_volume_features()
        protocol_features = self.extract_protocol_features()
        statistical_features = self.extract_statistical_features()
        behavioral_features = self.extract_behavioral_features()
        
        # Combine all features
        self.features = {
            **temporal_features,
            **volume_features,
            **protocol_features,
            **statistical_features,
            **behavioral_features
        }
        
        # Add session ID
        self.features['session_id'] = self._generate_session_id()
        
        return self.features
    
    def extract_temporal_features(self) -> Dict:
        """Extract time-based features."""
        if not self.packets:
            return {}
        
        timestamps = [float(pkt.time) for pkt in self.packets if hasattr(pkt, 'time')]
        
        if not timestamps:
            return {}
        
        # Sort timestamps
        timestamps = sorted(timestamps)
        
        # Duration
        duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0
        
        # Inter-arrival times
        inter_arrival_times = np.diff(timestamps)
        
        # Start time analysis
        start_time = datetime.fromtimestamp(timestamps[0])
        
        # Business hours check (9 AM - 5 PM, Mon-Fri)
        is_business_hours = (
            9 <= start_time.hour < 17 and
            start_time.weekday() < 5  # Monday = 0, Friday = 4
        )
        
        is_weekend = start_time.weekday() >= 5
        
        # Packet rate
        packet_rate = len(self.packets) / duration if duration > 0 else 0
        
        features = {
            'duration_seconds': duration,
            'inter_arrival_time_mean': float(np.mean(inter_arrival_times)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_std': float(np.std(inter_arrival_times)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_min': float(np.min(inter_arrival_times)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_max': float(np.max(inter_arrival_times)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_p25': float(np.percentile(inter_arrival_times, 25)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_p50': float(np.percentile(inter_arrival_times, 50)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_p75': float(np.percentile(inter_arrival_times, 75)) if len(inter_arrival_times) > 0 else 0,
            'inter_arrival_time_p95': float(np.percentile(inter_arrival_times, 95)) if len(inter_arrival_times) > 0 else 0,
            'packet_rate': packet_rate,
            'time_hour': start_time.hour,
            'is_business_hours': is_business_hours,
            'is_weekend': is_weekend,
            'session_start': start_time.isoformat(),
            'session_end': datetime.fromtimestamp(timestamps[-1]).isoformat(),
        }
        
        return features
    
    def extract_volume_features(self) -> Dict:
        """Extract data volume features."""
        if not self.packets:
            return {}
        
        total_bytes = 0
        bytes_client_to_server = 0
        bytes_server_to_client = 0
        packet_sizes = []
        
        packets_inbound = 0
        packets_outbound = 0
        
        # Identify flow direction (heuristic: look for VNC port)
        for pkt in self.packets:
            if not pkt.haslayer(TCP):
                continue
            
            size = len(pkt)
            packet_sizes.append(size)
            total_bytes += size
            
            tcp_layer = pkt[TCP]
            
            # Direction based on VNC port
            if tcp_layer.dport == self.vnc_port or tcp_layer.dport in range(5900, 5910):
                bytes_client_to_server += size
                packets_outbound += 1
            elif tcp_layer.sport == self.vnc_port or tcp_layer.sport in range(5900, 5910):
                bytes_server_to_client += size
                packets_inbound += 1
            else:
                # If port detection fails, use heuristic
                total_bytes += size
        
        packet_sizes = np.array(packet_sizes)
        
        # Calculate rates
        duration = self.features.get('duration_seconds', 1)
        if duration == 0:
            duration = 1
        
        data_rate = total_bytes / duration
        
        features = {
            'total_bytes': total_bytes,
            'bytes_client_to_server': bytes_client_to_server,
            'bytes_server_to_client': bytes_server_to_client,
            'packets_total': len(self.packets),
            'packets_inbound': packets_inbound,
            'packets_outbound': packets_outbound,
            'avg_packet_size': float(np.mean(packet_sizes)) if len(packet_sizes) > 0 else 0,
            'packet_size_std': float(np.std(packet_sizes)) if len(packet_sizes) > 0 else 0,
            'packet_size_variance': float(np.var(packet_sizes)) if len(packet_sizes) > 0 else 0,
            'packet_size_min': float(np.min(packet_sizes)) if len(packet_sizes) > 0 else 0,
            'packet_size_max': float(np.max(packet_sizes)) if len(packet_sizes) > 0 else 0,
            'data_transfer_rate': data_rate,
        }
        
        return features
    
    def extract_protocol_features(self) -> Dict:
        """Extract VNC protocol-specific features."""
        if not self.packets:
            return {}
        
        # VNC-specific analysis
        handshake_count = 0
        large_packets = 0  # Potential screen updates
        small_packets = 0  # Potential mouse/keyboard events
        
        clipboard_indicators = 0
        potential_file_transfers = 0
        
        for pkt in self.packets:
            if not pkt.haslayer(Raw):
                continue
            
            payload = bytes(pkt[Raw].load)
            size = len(payload)
            
            # Handshake detection (RFB protocol)
            if b'RFB' in payload[:10]:
                handshake_count += 1
            
            # Large packets might be screen updates
            if size > 1000:
                large_packets += 1
            
            # Small packets might be input events
            if size < 100:
                small_packets += 1
            
            # Clipboard detection (heuristic)
            if size > 500 and size < 10000:
                clipboard_indicators += 1
            
            # File transfer detection (very large unidirectional bursts)
            if size > 5000:
                potential_file_transfers += 1
        
        # Screen update frequency estimation
        duration = self.features.get('duration_seconds', 1)
        if duration == 0:
            duration = 1
        
        screen_update_frequency = large_packets / duration
        
        # Mouse/keyboard event density
        input_event_density = small_packets / duration
        
        features = {
            'handshake_count': handshake_count,
            'large_packet_count': large_packets,
            'small_packet_count': small_packets,
            'screen_update_frequency': screen_update_frequency,
            'input_event_density': input_event_density,
            'clipboard_indicators': clipboard_indicators,
            'potential_file_transfers': potential_file_transfers,
            'large_transfer_detected': potential_file_transfers > 5,
        }
        
        return features
    
    def extract_statistical_features(self) -> Dict:
        """Extract statistical properties."""
        if not self.packets:
            return {}
        
        # Collect payloads
        payloads = []
        tcp_flags = defaultdict(int)
        retransmissions = 0
        
        for pkt in self.packets:
            if pkt.haslayer(Raw):
                payloads.append(bytes(pkt[Raw].load))
            
            if pkt.haslayer(TCP):
                tcp_layer = pkt[TCP]
                
                # TCP flags
                if tcp_layer.flags.S:
                    tcp_flags['SYN'] += 1
                if tcp_layer.flags.A:
                    tcp_flags['ACK'] += 1
                if tcp_layer.flags.F:
                    tcp_flags['FIN'] += 1
                if tcp_layer.flags.R:
                    tcp_flags['RST'] += 1
                if tcp_layer.flags.P:
                    tcp_flags['PSH'] += 1
        
        # Calculate payload entropy
        if payloads:
            combined_payload = b''.join(payloads)
            payload_entropy = self.calculate_entropy(combined_payload)
            
            # Byte distribution
            byte_counts = np.bincount(list(combined_payload), minlength=256)
            byte_distribution_entropy = scipy_entropy(byte_counts + 1e-10)
        else:
            payload_entropy = 0
            byte_distribution_entropy = 0
        
        # Connection symmetry (ratio of inbound/outbound)
        bytes_in = self.features.get('bytes_server_to_client', 0)
        bytes_out = self.features.get('bytes_client_to_server', 0)
        
        if bytes_in + bytes_out > 0:
            connection_symmetry = min(bytes_in, bytes_out) / max(bytes_in, bytes_out)
        else:
            connection_symmetry = 0
        
        # Retransmission rate (simplified heuristic)
        total_packets = len(self.packets)
        retransmission_rate = retransmissions / total_packets if total_packets > 0 else 0
        
        features = {
            'payload_entropy': payload_entropy,
            'byte_distribution_entropy': byte_distribution_entropy,
            'connection_symmetry': connection_symmetry,
            'retransmission_rate': retransmission_rate,
            'tcp_syn_count': tcp_flags.get('SYN', 0),
            'tcp_ack_count': tcp_flags.get('ACK', 0),
            'tcp_fin_count': tcp_flags.get('FIN', 0),
            'tcp_rst_count': tcp_flags.get('RST', 0),
            'tcp_psh_count': tcp_flags.get('PSH', 0),
        }
        
        return features
    
    def extract_behavioral_features(self) -> Dict:
        """Extract behavioral patterns."""
        if not self.packets:
            return {}
        
        timestamps = [float(pkt.time) for pkt in self.packets if hasattr(pkt, 'time')]
        timestamps = sorted(timestamps)
        
        # Detect bursts
        burst_info = self.detect_bursts(timestamps, threshold=0.5)
        
        # Detect idle periods
        inter_arrival_times = np.diff(timestamps)
        idle_threshold = 5.0  # seconds
        idle_periods = np.sum(inter_arrival_times > idle_threshold)
        
        # Activity rhythm (coefficient of variation of inter-arrival times)
        if len(inter_arrival_times) > 0:
            cv = np.std(inter_arrival_times) / (np.mean(inter_arrival_times) + 1e-10)
        else:
            cv = 0
        
        # Connection establishment pattern
        syn_count = self.features.get('tcp_syn_count', 0)
        
        # Session termination type
        fin_count = self.features.get('tcp_fin_count', 0)
        rst_count = self.features.get('tcp_rst_count', 0)
        
        graceful_termination = fin_count > rst_count
        
        features = {
            'burst_count': burst_info['burst_count'],
            'max_burst_duration': burst_info['max_burst_duration'],
            'avg_burst_duration': burst_info['avg_burst_duration'],
            'idle_periods_count': int(idle_periods),
            'activity_rhythm_cv': cv,
            'connection_count': syn_count,
            'graceful_termination': graceful_termination,
        }
        
        return features
    
    def calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of byte sequence.
        
        Args:
            data: Byte sequence
            
        Returns:
            float: Shannon entropy (0-8 bits)
        """
        if not data:
            return 0.0
        
        # Count byte frequencies
        byte_counts = np.bincount(list(data), minlength=256)
        
        # Calculate probabilities
        probabilities = byte_counts / len(data)
        
        # Remove zero probabilities
        probabilities = probabilities[probabilities > 0]
        
        # Calculate Shannon entropy
        entropy_value = -np.sum(probabilities * np.log2(probabilities))
        
        return float(entropy_value)
    
    def detect_bursts(self, timestamps: List[float], threshold: float = 0.5) -> Dict:
        """
        Detect burst patterns in packet timing.
        
        Args:
            timestamps: List of packet timestamps
            threshold: Time gap to define burst boundary (seconds)
            
        Returns:
            dict: Burst statistics
        """
        if len(timestamps) < 2:
            return {
                'burst_count': 0,
                'max_burst_duration': 0,
                'avg_burst_duration': 0,
            }
        
        inter_arrival_times = np.diff(timestamps)
        
        # Identify burst boundaries (gaps > threshold)
        burst_boundaries = np.where(inter_arrival_times > threshold)[0]
        
        burst_count = len(burst_boundaries) + 1
        
        # Calculate burst durations
        burst_durations = []
        
        if len(burst_boundaries) == 0:
            # Single continuous burst
            burst_durations.append(timestamps[-1] - timestamps[0])
        else:
            # Multiple bursts
            start_idx = 0
            for boundary_idx in burst_boundaries:
                burst_duration = timestamps[boundary_idx] - timestamps[start_idx]
                burst_durations.append(burst_duration)
                start_idx = boundary_idx + 1
            
            # Last burst
            if start_idx < len(timestamps):
                burst_duration = timestamps[-1] - timestamps[start_idx]
                burst_durations.append(burst_duration)
        
        max_burst_duration = max(burst_durations) if burst_durations else 0
        avg_burst_duration = np.mean(burst_durations) if burst_durations else 0
        
        return {
            'burst_count': burst_count,
            'max_burst_duration': float(max_burst_duration),
            'avg_burst_duration': float(avg_burst_duration),
        }
    
    def to_dataframe(self) -> pd.DataFrame:
        """
        Convert features to pandas DataFrame (single row).
        
        Returns:
            pd.DataFrame: Feature dataframe
        """
        if not self.features:
            self.extract_features()
        
        return pd.DataFrame([self.features])
    
    def save_features(self, output_path: str, format: str = 'json'):
        """
        Save extracted features to file.
        
        Args:
            output_path: Output file path
            format: 'json' or 'csv'
        """
        if not self.features:
            self.extract_features()
        
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        if format == 'json':
            with open(output_path, 'w') as f:
                json.dump(self.features, f, indent=2, default=str)
        elif format == 'csv':
            df = self.to_dataframe()
            df.to_csv(output_path, index=False)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    def _generate_session_id(self) -> str:
        """Generate unique session identifier."""
        if not self.packets:
            return "unknown"
        
        # Try to extract source/destination from first packet
        for pkt in self.packets:
            if pkt.haslayer(IP) and pkt.haslayer(TCP):
                src_ip = pkt[IP].src
                src_port = pkt[TCP].sport
                dst_ip = pkt[IP].dst
                dst_port = pkt[TCP].dport
                
                return f"{src_ip}:{src_port}->{dst_ip}:{dst_port}"
        
        return "unknown"


def main():
    """Example usage of VNCFeatureExtractor."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python feature_extractor.py <pcap_file>")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    
    print(f"Extracting features from {pcap_file}...")
    
    extractor = VNCFeatureExtractor(pcap_path=pcap_file)
    features = extractor.extract_features()
    
    print(f"\nExtracted {len(features)} features:")
    print(json.dumps(features, indent=2, default=str))
    
    # Save to file
    output_file = pcap_file.replace('.pcap', '_features.json')
    extractor.save_features(output_file)
    print(f"\nFeatures saved to {output_file}")


if __name__ == "__main__":
    main()
