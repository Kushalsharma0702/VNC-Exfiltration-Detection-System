"""
Automated Reporting System
=========================

Generate comprehensive security reports:
- Incident reports (real-time)
- Daily summary reports
- Weekly trend reports
- Model performance reports
- Compliance reports
"""

import json
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import numpy as np
import pandas as pd
from jinja2 import Template


class AutoReporter:
    """Automated report generation for VNC exfiltration detection."""

    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize reporter with configuration.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.reports_dir = self.config.get('reports_dir', 'ml/reports')
        os.makedirs(self.reports_dir, exist_ok=True)
    
    def generate_incident_report(self, alert: Dict, ml_result: Dict) -> Dict:
        """
        Create comprehensive incident report.
        
        Args:
            alert: Alert dictionary
            ml_result: ML analysis results
            
        Returns:
            dict: Complete incident report
        """
        report_id = self._generate_report_id('incident')
        
        report = {
            'report_id': report_id,
            'report_type': 'incident',
            'alert_id': alert.get('alert_id', 'unknown'),
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'severity': ml_result.get('risk_level', 'unknown'),
            
            'executive_summary': self._generate_executive_summary(alert, ml_result),
            'technical_details': self._extract_technical_details(alert, ml_result),
            'timeline': self._build_timeline(alert),
            'iocs': self._extract_iocs(alert, ml_result),
            'root_cause': self._analyze_root_cause(ml_result),
            'impact_assessment': self._assess_impact(alert, ml_result),
            'remediation_steps': ml_result.get('recommended_actions', []),
            'related_incidents': [],  # TODO: Implement similarity search
            
            'attachments': {
                'pcap_file': alert.get('pcap_file'),
                'feature_analysis': ml_result.get('explanation', {}),
            }
        }
        
        # Save report
        self._save_report(report, formats=['json', 'html'])
        
        return report
    
    def generate_daily_report(self, date: str) -> Dict:
        """
        Generate comprehensive daily summary.
        
        Args:
            date: Date string (YYYY-MM-DD)
            
        Returns:
            dict: Daily report
        """
        alerts = self._load_alerts_for_date(date)
        sessions = self._load_sessions_for_date(date)
        
        report = {
            'report_type': 'daily_summary',
            'date': date,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            
            'statistics': {
                'total_sessions': len(sessions),
                'total_alerts': len(alerts),
                'alert_rate': len(alerts) / len(sessions) * 100 if sessions else 0,
                'high_risk_count': sum(1 for a in alerts if a.get('severity') == 'high'),
                'critical_risk_count': sum(1 for a in alerts if a.get('severity') == 'critical'),
                'false_positives': sum(1 for a in alerts if a.get('false_positive', False)),
                'avg_detection_time_ms': np.mean([a.get('processing_time_ms', 0) for a in alerts]) if alerts else 0,
            },
            
            'alert_breakdown': self._breakdown_alerts_by_category(alerts),
            'top_risk_sources': self._identify_top_risk_sources(alerts, top_n=10),
            'trends': self._analyze_trends(date, lookback_days=7),
            'recommendations': self._generate_daily_recommendations(alerts),
        }
        
        # Save report
        self._save_report(report, formats=['json', 'html', 'pdf'])
        
        return report
    
    def generate_weekly_report(self, week_start: str) -> Dict:
        """
        Comprehensive weekly analysis.
        
        Args:
            week_start: Week start date (YYYY-MM-DD)
            
        Returns:
            dict: Weekly report
        """
        week_end = (datetime.fromisoformat(week_start) + timedelta(days=6)).strftime('%Y-%m-%d')
        
        # Load week's data
        alerts = self._load_alerts_for_range(week_start, week_end)
        
        report = {
            'report_type': 'weekly_summary',
            'week_start': week_start,
            'week_end': week_end,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            
            'overview': self._generate_week_overview(alerts),
            'key_incidents': self._select_key_incidents(alerts, top_n=10),
            'pattern_analysis': self._perform_pattern_clustering(alerts),
            'security_posture': self._assess_security_posture(alerts),
            'strategic_recommendations': self._generate_strategic_recommendations(alerts),
        }
        
        # Save report
        self._save_report(report, formats=['json', 'html', 'pdf'])
        
        return report
    
    def _generate_executive_summary(self, alert: Dict, ml_result: Dict) -> str:
        """Generate non-technical summary for management."""
        confidence = ml_result.get('confidence', 0) * 100
        risk = ml_result.get('risk_level', 'unknown')
        bytes_sent = alert.get('bytes_sent', 0)
        src_ip = alert.get('src_ip', 'unknown')
        dst_ip = alert.get('dst_ip', 'unknown')
        
        indicators = ml_result.get('primary_indicators', [])
        indicators_str = ', '.join(indicators[:3]) if indicators else 'Multiple anomalous behaviors'
        
        summary = f"""
EXECUTIVE SUMMARY

A {risk.upper()} risk VNC data exfiltration attempt was detected with {confidence:.0f}% 
confidence. The incident involved suspicious data transfer of {bytes_sent:,} bytes 
from {src_ip} to the VNC server at {dst_ip}.

KEY FINDINGS:
- Anomaly Score: {ml_result.get('anomaly_score', 0):.1f}/10
- Primary Indicators: {indicators_str}
- Business Impact: {self._assess_business_impact(alert)}

IMMEDIATE ACTIONS TAKEN:
- Alert generated and logged
- Network traffic captured for forensic analysis
- Incident flagged for security team review

RECOMMENDED NEXT STEPS:
{self._format_recommendations(ml_result.get('recommended_actions', []))}
"""
        
        return summary.strip()
    
    def _extract_technical_details(self, alert: Dict, ml_result: Dict) -> Dict:
        """Extract technical details."""
        features = ml_result.get('features', {})
        
        return {
            'network': {
                'source_ip': alert.get('src_ip'),
                'source_port': alert.get('src_port'),
                'destination_ip': alert.get('dst_ip'),
                'destination_port': alert.get('dst_port'),
            },
            'session': {
                'duration_seconds': features.get('duration_seconds', 0),
                'total_bytes': features.get('total_bytes', 0),
                'packet_count': features.get('packets_total', 0),
                'start_time': features.get('session_start'),
                'end_time': features.get('session_end'),
            },
            'behavioral': {
                'payload_entropy': features.get('payload_entropy', 0),
                'burst_count': features.get('burst_count', 0),
                'connection_symmetry': features.get('connection_symmetry', 0),
                'data_transfer_rate': features.get('data_transfer_rate', 0),
            },
            'ml_analysis': {
                'model_type': 'VNC Exfiltration Detector',
                'prediction': ml_result.get('prediction'),
                'confidence': ml_result.get('confidence'),
                'anomaly_score': ml_result.get('anomaly_score'),
            }
        }
    
    def _build_timeline(self, alert: Dict) -> List[Dict]:
        """Build timeline of events."""
        timeline = [
            {
                'timestamp': alert.get('timestamp'),
                'event': 'Session Started',
                'description': f"VNC connection initiated from {alert.get('src_ip')}",
            },
            {
                'timestamp': alert.get('timestamp'),
                'event': 'Data Transfer',
                'description': f"Transferred {alert.get('bytes_sent', 0):,} bytes",
            },
            {
                'timestamp': alert.get('timestamp'),
                'event': 'Alert Generated',
                'description': f"ML model detected anomalous behavior",
            },
        ]
        
        return timeline
    
    def _extract_iocs(self, alert: Dict, ml_result: Dict) -> List[Dict]:
        """Extract Indicators of Compromise."""
        features = ml_result.get('features', {})
        
        iocs = [
            {'type': 'ip_address', 'value': alert.get('src_ip'), 'context': 'Source of exfiltration attempt'},
            {'type': 'port', 'value': alert.get('src_port'), 'context': 'Source port'},
            {'type': 'bytes_transferred', 'value': features.get('total_bytes'), 'context': 'Data volume'},
            {'type': 'session_duration', 'value': features.get('duration_seconds'), 'context': 'Session length'},
        ]
        
        # Add behavioral IOCs
        entropy = features.get('payload_entropy', 0)
        if entropy > 7.5:
            iocs.append({
                'type': 'high_entropy_traffic',
                'value': entropy,
                'context': 'Possible encrypted/compressed data exfiltration'
            })
        
        if not features.get('is_business_hours', True):
            iocs.append({
                'type': 'off_hours_activity',
                'value': features.get('time_hour'),
                'context': 'Activity outside business hours'
            })
        
        return iocs
    
    def _analyze_root_cause(self, ml_result: Dict) -> Dict:
        """ML-driven root cause analysis."""
        explanation = ml_result.get('explanation', {}).get('shap_values', {})
        
        if not explanation:
            return {'factors': [], 'confidence': 'low'}
        
        # Sort features by contribution
        sorted_features = sorted(explanation.items(), key=lambda x: abs(x[1]), reverse=True)
        
        primary_factors = []
        contributing_factors = []
        
        for feature, contribution in sorted_features[:10]:
            factor = {
                'feature': feature,
                'contribution': contribution,
                'description': self._get_feature_description(feature),
            }
            
            if abs(contribution) > 0.1:
                primary_factors.append(factor)
            else:
                contributing_factors.append(factor)
        
        return {
            'primary_factors': primary_factors,
            'contributing_factors': contributing_factors,
            'confidence': 'high' if primary_factors else 'medium',
        }
    
    def _assess_impact(self, alert: Dict, ml_result: Dict) -> Dict:
        """Assess business impact."""
        severity = ml_result.get('severity', 5)
        bytes_sent = alert.get('bytes_sent', 0)
        
        # Estimate impact
        if severity >= 9:
            impact_level = 'Critical'
            business_impact = 'Potential major data breach. Immediate executive notification required.'
        elif severity >= 7:
            impact_level = 'High'
            business_impact = 'Significant data exfiltration detected. Urgent investigation needed.'
        elif severity >= 5:
            impact_level = 'Medium'
            business_impact = 'Suspicious activity detected. Investigation recommended.'
        else:
            impact_level = 'Low'
            business_impact = 'Minor anomaly detected. Continue monitoring.'
        
        return {
            'impact_level': impact_level,
            'business_impact': business_impact,
            'estimated_data_loss_bytes': bytes_sent,
            'estimated_data_loss_mb': bytes_sent / (1024 * 1024),
        }
    
    def _assess_business_impact(self, alert: Dict) -> str:
        """Simple business impact assessment."""
        bytes_sent = alert.get('bytes_sent', 0)
        
        if bytes_sent > 10_000_000:  # > 10MB
            return 'High - Potential major data loss'
        elif bytes_sent > 1_000_000:  # > 1MB
            return 'Medium - Significant data transfer'
        else:
            return 'Low - Limited data volume'
    
    def _format_recommendations(self, actions: List[str]) -> str:
        """Format recommendations as bullet list."""
        if not actions:
            return '- No specific recommendations'
        
        return '\n'.join(f'- {action}' for action in actions)
    
    def _breakdown_alerts_by_category(self, alerts: List[Dict]) -> Dict:
        """Categorize alerts by various dimensions."""
        if not alerts:
            return {}
        
        breakdown = {
            'by_severity': defaultdict(int),
            'by_hour': defaultdict(int),
            'by_source_ip': defaultdict(int),
            'by_day_of_week': defaultdict(int),
        }
        
        for alert in alerts:
            # Severity
            severity = alert.get('severity', 'unknown')
            breakdown['by_severity'][severity] += 1
            
            # Hour
            timestamp = alert.get('timestamp', '')
            if timestamp:
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    breakdown['by_hour'][dt.hour] += 1
                    breakdown['by_day_of_week'][dt.strftime('%A')] += 1
                except:
                    pass
            
            # Source IP
            src_ip = alert.get('src_ip', 'unknown')
            breakdown['by_source_ip'][src_ip] += 1
        
        # Convert to regular dicts
        return {
            'by_severity': dict(breakdown['by_severity']),
            'by_hour': dict(breakdown['by_hour']),
            'by_source_ip': dict(breakdown['by_source_ip']),
            'by_day_of_week': dict(breakdown['by_day_of_week']),
        }
    
    def _identify_top_risk_sources(self, alerts: List[Dict], top_n: int = 10) -> List[Dict]:
        """Identify top risk sources."""
        if not alerts:
            return []
        
        source_risk = defaultdict(lambda: {'count': 0, 'total_bytes': 0, 'max_severity': 0})
        
        for alert in alerts:
            src_ip = alert.get('src_ip', 'unknown')
            source_risk[src_ip]['count'] += 1
            source_risk[src_ip]['total_bytes'] += alert.get('bytes_sent', 0)
            
            severity_map = {'critical': 10, 'high': 8, 'medium': 5, 'low': 2}
            severity = severity_map.get(alert.get('severity', 'low'), 0)
            source_risk[src_ip]['max_severity'] = max(source_risk[src_ip]['max_severity'], severity)
        
        # Sort by risk score (combination of count and severity)
        top_sources = sorted(
            [{'ip': ip, **data} for ip, data in source_risk.items()],
            key=lambda x: x['count'] * x['max_severity'],
            reverse=True
        )[:top_n]
        
        return top_sources
    
    def _analyze_trends(self, date: str, lookback_days: int = 7) -> Dict:
        """Compare current day with historical trends."""
        current_alerts = self._load_alerts_for_date(date)
        
        # Load historical data
        historical_counts = []
        for i in range(1, lookback_days + 1):
            past_date = (datetime.fromisoformat(date) - timedelta(days=i)).strftime('%Y-%m-%d')
            past_alerts = self._load_alerts_for_date(past_date)
            historical_counts.append(len(past_alerts))
        
        avg_historical = np.mean(historical_counts) if historical_counts else 0
        current_count = len(current_alerts)
        
        if avg_historical > 0:
            trend_pct = ((current_count - avg_historical) / avg_historical) * 100
        else:
            trend_pct = 0
        
        return {
            'current_count': current_count,
            'historical_average': avg_historical,
            'trend_percentage': trend_pct,
            'trend_direction': 'increasing' if trend_pct > 10 else 'decreasing' if trend_pct < -10 else 'stable',
        }
    
    def _generate_daily_recommendations(self, alerts: List[Dict]) -> List[str]:
        """Generate recommendations based on daily alerts."""
        recommendations = []
        
        if not alerts:
            recommendations.append('No alerts detected today. Continue regular monitoring.')
            return recommendations
        
        # High alert volume
        if len(alerts) > 20:
            recommendations.append('High alert volume detected. Review detection thresholds.')
        
        # Off-hours activity
        off_hours_count = sum(1 for a in alerts 
                              if not a.get('features', {}).get('is_business_hours', True))
        if off_hours_count > 5:
            recommendations.append(f'{off_hours_count} alerts during off-hours. Investigate unauthorized access.')
        
        # Repeat offenders
        source_counts = defaultdict(int)
        for alert in alerts:
            source_counts[alert.get('src_ip', 'unknown')] += 1
        
        repeat_sources = [ip for ip, count in source_counts.items() if count > 3]
        if repeat_sources:
            recommendations.append(f'Multiple alerts from same sources: {", ".join(repeat_sources)}. Consider blocking.')
        
        return recommendations
    
    def _generate_week_overview(self, alerts: List[Dict]) -> Dict:
        """Generate week overview statistics."""
        return {
            'total_alerts': len(alerts),
            'critical_count': sum(1 for a in alerts if a.get('severity') == 'critical'),
            'high_count': sum(1 for a in alerts if a.get('severity') == 'high'),
            'unique_sources': len(set(a.get('src_ip') for a in alerts)),
            'total_bytes_exfiltrated': sum(a.get('bytes_sent', 0) for a in alerts),
        }
    
    def _select_key_incidents(self, alerts: List[Dict], top_n: int = 10) -> List[Dict]:
        """Select most important incidents from week."""
        if not alerts:
            return []
        
        # Score by severity and data volume
        severity_map = {'critical': 10, 'high': 8, 'medium': 5, 'low': 2}
        
        scored_alerts = [
            {
                **alert,
                'importance_score': severity_map.get(alert.get('severity', 'low'), 0) * 
                                   (1 + np.log10(alert.get('bytes_sent', 1)))
            }
            for alert in alerts
        ]
        
        # Sort and return top N
        return sorted(scored_alerts, key=lambda x: x['importance_score'], reverse=True)[:top_n]
    
    def _perform_pattern_clustering(self, alerts: List[Dict]) -> Dict:
        """Use ML clustering to identify attack patterns."""
        # Simplified pattern analysis
        patterns = {
            'large_transfers': [a for a in alerts if a.get('bytes_sent', 0) > 5_000_000],
            'off_hours': [a for a in alerts if not a.get('features', {}).get('is_business_hours', True)],
            'high_entropy': [a for a in alerts if a.get('features', {}).get('payload_entropy', 0) > 7.5],
        }
        
        return {
            'patterns_detected': len([p for p in patterns.values() if p]),
            'pattern_details': {
                name: {'count': len(alerts_list), 'description': self._describe_pattern(name)}
                for name, alerts_list in patterns.items() if alerts_list
            }
        }
    
    def _describe_pattern(self, pattern_name: str) -> str:
        """Describe pattern type."""
        descriptions = {
            'large_transfers': 'Large file transfers detected (>5MB)',
            'off_hours': 'Activity outside business hours',
            'high_entropy': 'Encrypted or compressed data transfers',
        }
        return descriptions.get(pattern_name, pattern_name)
    
    def _assess_security_posture(self, alerts: List[Dict]) -> Dict:
        """Assess overall security posture."""
        if not alerts:
            return {'posture': 'good', 'score': 90}
        
        critical_count = sum(1 for a in alerts if a.get('severity') == 'critical')
        high_count = sum(1 for a in alerts if a.get('severity') == 'high')
        
        # Score out of 100 (lower alerts = better)
        score = max(0, 100 - (critical_count * 10 + high_count * 5))
        
        if score >= 80:
            posture = 'good'
        elif score >= 60:
            posture = 'fair'
        else:
            posture = 'poor'
        
        return {
            'posture': posture,
            'score': score,
            'critical_issues': critical_count,
            'high_issues': high_count,
        }
    
    def _generate_strategic_recommendations(self, alerts: List[Dict]) -> List[str]:
        """Generate strategic recommendations."""
        recommendations = []
        
        if not alerts:
            recommendations.append('Maintain current security controls.')
            return recommendations
        
        posture = self._assess_security_posture(alerts)
        
        if posture['score'] < 60:
            recommendations.append('Consider implementing additional access controls on VNC servers.')
            recommendations.append('Review and update VNC authentication policies.')
        
        recommendations.append('Schedule regular security awareness training for VNC users.')
        recommendations.append('Implement data loss prevention (DLP) policies.')
        
        return recommendations
    
    def _load_alerts_for_date(self, date: str) -> List[Dict]:
        """Load alerts for specific date."""
        # TODO: Implement actual loading from database/files
        return []
    
    def _load_sessions_for_date(self, date: str) -> List[Dict]:
        """Load all sessions for specific date."""
        # TODO: Implement actual loading
        return []
    
    def _load_alerts_for_range(self, start_date: str, end_date: str) -> List[Dict]:
        """Load alerts for date range."""
        # TODO: Implement actual loading
        return []
    
    def _get_feature_description(self, feature: str) -> str:
        """Get human-readable feature description."""
        descriptions = {
            'total_bytes': 'Total data transferred',
            'payload_entropy': 'Data randomness/encryption indicator',
            'duration_seconds': 'Session length',
            'burst_count': 'Number of data bursts',
            'connection_symmetry': 'Traffic balance (in/out)',
            'is_business_hours': 'Time of day',
        }
        return descriptions.get(feature, feature.replace('_', ' ').title())
    
    def _generate_report_id(self, report_type: str) -> str:
        """Generate unique report ID."""
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
        return f"{report_type}_{timestamp}"
    
    def _save_report(self, report: Dict, formats: List[str]):
        """Save report in multiple formats."""
        report_id = report['report_id']
        
        for fmt in formats:
            if fmt == 'json':
                filepath = os.path.join(self.reports_dir, f'{report_id}.json')
                with open(filepath, 'w') as f:
                    json.dump(report, f, indent=2, default=str)
                print(f"Report saved: {filepath}")
                
            elif fmt == 'html':
                filepath = os.path.join(self.reports_dir, f'{report_id}.html')
                html_content = self._generate_html_report(report)
                with open(filepath, 'w') as f:
                    f.write(html_content)
                print(f"HTML report saved: {filepath}")
                
            elif fmt == 'pdf':
                # TODO: Implement PDF generation
                print(f"PDF generation not yet implemented")
    
    def _generate_html_report(self, report: Dict) -> str:
        """Generate HTML report from template."""
        html_template = """
<!DOCTYPE html>
<html>
<head>
    <title>{{ report.report_type | title }} Report - {{ report.report_id }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        h1 { color: #2c3e50; }
        h2 { color: #34495e; margin-top: 30px; }
        .summary { background: #ecf0f1; padding: 20px; border-radius: 5px; }
        .metric { display: inline-block; margin: 10px 20px; }
        .metric-label { font-weight: bold; }
        .metric-value { font-size: 24px; color: #3498db; }
        table { border-collapse: collapse; width: 100%; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #3498db; color: white; }
        .critical { color: #e74c3c; font-weight: bold; }
        .high { color: #e67e22; font-weight: bold; }
        .medium { color: #f39c12; }
        .low { color: #2ecc71; }
    </style>
</head>
<body>
    <h1>{{ report.report_type | title }} Report</h1>
    <p><strong>Report ID:</strong> {{ report.report_id }}</p>
    <p><strong>Generated:</strong> {{ report.generated_at }}</p>
    
    {% if report.executive_summary %}
    <h2>Executive Summary</h2>
    <div class="summary">
        <pre>{{ report.executive_summary }}</pre>
    </div>
    {% endif %}
    
    {% if report.statistics %}
    <h2>Statistics</h2>
    {% for key, value in report.statistics.items() %}
    <div class="metric">
        <div class="metric-label">{{ key | replace('_', ' ') | title }}</div>
        <div class="metric-value">{{ value }}</div>
    </div>
    {% endfor %}
    {% endif %}
    
    <h2>Details</h2>
    <pre>{{ report | tojson(indent=2) }}</pre>
</body>
</html>
"""
        
        template = Template(html_template)
        return template.render(report=report)


def main():
    """Example usage."""
    reporter = AutoReporter()
    
    # Example incident report
    alert = {
        'alert_id': 'alert_001',
        'src_ip': '192.168.1.50',
        'dst_ip': '172.25.0.10',
        'bytes_sent': 5_000_000,
        'timestamp': datetime.now(timezone.utc).isoformat(),
    }
    
    ml_result = {
        'prediction': 'exfiltration',
        'confidence': 0.95,
        'anomaly_score': 9.5,
        'risk_level': 'high',
        'severity': 9,
        'primary_indicators': ['Large data transfer', 'High entropy', 'Off-hours activity'],
        'recommended_actions': ['Block source IP', 'Investigate server logs', 'Review PCAP file'],
        'features': {},
        'explanation': {},
    }
    
    print("Generating incident report...")
    report = reporter.generate_incident_report(alert, ml_result)
    print(f"Report ID: {report['report_id']}")


if __name__ == "__main__":
    main()
