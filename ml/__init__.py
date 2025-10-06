"""
ML Pipeline for VNC Exfiltration Detection
==========================================

This package provides machine learning capabilities for detecting
VNC data exfiltration through behavioral analysis.

Components:
- feature_extractor: Extract behavioral features from VNC traffic
- train_model: Training pipeline for ML models
- inference_engine: Real-time prediction engine
- auto_reporter: Automated report generation
- integration: Integration with existing monitor
"""

__version__ = "1.0.0"
__author__ = "VNC Exfil Detection Team"

from .feature_extractor import VNCFeatureExtractor
from .inference_engine import RealtimeInferenceEngine

__all__ = [
    'VNCFeatureExtractor',
    'RealtimeInferenceEngine',
]
