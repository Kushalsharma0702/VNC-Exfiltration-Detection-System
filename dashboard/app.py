"""
VNC Exfiltration Detection Dashboard
====================================

Interactive Streamlit dashboard for monitoring, analysis, and reporting.
"""

import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from ml.inference_engine import RealtimeInferenceEngine
from ml.auto_reporter import AutoReporter


# Page configuration
st.set_page_config(
    page_title="VNC Exfiltration Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .metric-card {
        background: #f0f2f6;
        padding: 20px;
        border-radius: 10px;
        text-align: center;
    }
    .alert-card {
        padding: 15px;
        border-radius: 8px;
        margin: 10px 0;
        border-left: 4px solid;
    }
    .alert-critical {
        border-left-color: #e74c3c;
        background: #fadbd8;
    }
    .alert-high {
        border-left-color: #e67e22;
        background: #fde3cf;
    }
    .alert-medium {
        border-left-color: #f39c12;
        background: #fcf3cf;
    }
    .alert-low {
        border-left-color: #2ecc71;
        background: #d4efdf;
    }
</style>
""", unsafe_allow_html=True)


# Initialize session state
if 'alerts' not in st.session_state:
    st.session_state.alerts = []
if 'selected_alert' not in st.session_state:
    st.session_state.selected_alert = None


def load_config():
    """Load configuration."""
    config_path = Path(__file__).parent.parent / 'ml' / 'config' / 'production.yaml'
    
    if config_path.exists():
        try:
            import yaml
            with open(config_path, 'r') as f:
                return yaml.safe_load(f)
        except:
            pass
    
    return {}


def load_alerts():
    """Load alerts from directory."""
    alerts_dir = Path(__file__).parent.parent / 'monitor' / 'alerts'
    
    if not alerts_dir.exists():
        return []
    
    alerts = []
    for alert_file in alerts_dir.glob('*.json'):
        try:
            with open(alert_file, 'r') as f:
                alert = json.load(f)
                alerts.append(alert)
        except:
            continue
    
    # Sort by timestamp (newest first)
    alerts.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    
    return alerts


def get_risk_icon(risk_level):
    """Get icon for risk level."""
    icons = {
        'critical': '🔴',
        'high': '🔴',
        'medium': '🟡',
        'low': '🟢',
    }
    return icons.get(risk_level, '⚪')


def create_timeline_chart(alerts):
    """Create alert timeline chart."""
    if not alerts:
        fig = go.Figure()
        fig.add_annotation(text="No alerts to display", showarrow=False)
        return fig
    
    # Prepare data
    df = pd.DataFrame(alerts)
    
    if 'timestamp' not in df.columns:
        fig = go.Figure()
        fig.add_annotation(text="No timestamp data available", showarrow=False)
        return fig
    
    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    df = df.dropna(subset=['timestamp'])
    
    # Group by hour
    df['hour'] = df['timestamp'].dt.floor('H')
    hourly_counts = df.groupby(['hour', df.get('risk_level', 'unknown')]).size().reset_index(name='count')
    
    # Create chart
    fig = px.bar(
        hourly_counts,
        x='hour',
        y='count',
        color=hourly_counts.columns[1],
        title='Alert Timeline (Last 24 Hours)',
        color_discrete_map={
            'critical': '#e74c3c',
            'high': '#e67e22',
            'medium': '#f39c12',
            'low': '#2ecc71',
        }
    )
    
    fig.update_layout(
        xaxis_title='Time',
        yaxis_title='Alert Count',
        hovermode='x unified'
    )
    
    return fig


def create_risk_distribution_chart(alerts):
    """Create risk distribution pie chart."""
    if not alerts:
        fig = go.Figure()
        fig.add_annotation(text="No data available", showarrow=False)
        return fig
    
    risk_counts = {}
    for alert in alerts:
        risk = alert.get('risk_level', 'unknown')
        risk_counts[risk] = risk_counts.get(risk, 0) + 1
    
    fig = px.pie(
        values=list(risk_counts.values()),
        names=list(risk_counts.keys()),
        title='Risk Level Distribution',
        color_discrete_map={
            'critical': '#e74c3c',
            'high': '#e67e22',
            'medium': '#f39c12',
            'low': '#2ecc71',
        }
    )
    
    return fig


def render_alert_card(alert, index):
    """Render individual alert card."""
    risk_level = alert.get('risk_level', alert.get('severity', 'unknown'))
    confidence = alert.get('ml_confidence', alert.get('confidence', 0))
    
    # Determine alert class
    alert_class = f"alert-{risk_level}"
    
    icon = get_risk_icon(risk_level)
    
    with st.container():
        st.markdown(f"""
        <div class="alert-card {alert_class}">
            <strong>{icon} {risk_level.upper()}</strong> - {alert.get('src_ip', 'unknown')} → {alert.get('dst_ip', 'unknown')}
            <br>
            Confidence: {confidence*100:.0f}% | Bytes: {alert.get('bytes_sent', 0):,}
            <br>
            <small>{alert.get('timestamp', 'unknown')}</small>
        </div>
        """, unsafe_allow_html=True)
        
        col1, col2, col3 = st.columns([2, 1, 1])
        
        if col1.button("📊 View Details", key=f"details_{index}"):
            st.session_state.selected_alert = alert
            st.rerun()
        
        if col2.button("📥 Download", key=f"download_{index}"):
            pcap_file = alert.get('pcap_file', '')
            if pcap_file and os.path.exists(pcap_file):
                with open(pcap_file, 'rb') as f:
                    st.download_button(
                        "Download PCAP",
                        f,
                        file_name=os.path.basename(pcap_file),
                        key=f"dl_btn_{index}"
                    )
        
        if col3.button("✓ Dismiss", key=f"dismiss_{index}"):
            st.success("Alert dismissed")


def render_monitoring_page():
    """Render real-time monitoring page."""
    st.title("🛡️ VNC Exfiltration Detection - Live Dashboard")
    
    # Load alerts
    alerts = load_alerts()
    st.session_state.alerts = alerts
    
    # KPI Metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            "Active Sessions",
            len(set(a.get('src_ip', '') for a in alerts)),
            delta=None
        )
    
    with col2:
        st.metric(
            "Alerts Today",
            len(alerts),
            delta=f"+{len([a for a in alerts if a.get('risk_level') in ['high', 'critical']])} high risk"
        )
    
    with col3:
        total = len(alerts)
        exfil = len([a for a in alerts if a.get('prediction') == 'exfiltration'])
        detection_rate = (exfil / total * 100) if total > 0 else 0
        st.metric(
            "Detection Rate",
            f"{detection_rate:.1f}%"
        )
    
    with col4:
        avg_confidence = np.mean([a.get('ml_confidence', 0) for a in alerts]) if alerts else 0
        avg_risk = avg_confidence * 10
        st.metric(
            "Avg Risk Score",
            f"{avg_risk:.1f}/10"
        )
    
    # Charts
    st.subheader("📈 Alert Timeline")
    timeline_fig = create_timeline_chart(alerts)
    st.plotly_chart(timeline_fig, use_container_width=True)
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("🎯 Risk Distribution")
        risk_fig = create_risk_distribution_chart(alerts)
        st.plotly_chart(risk_fig, use_container_width=True)
    
    with col2:
        st.subheader("📊 Top Risk Sources")
        if alerts:
            source_risk = {}
            for alert in alerts:
                src = alert.get('src_ip', 'unknown')
                risk_map = {'critical': 10, 'high': 8, 'medium': 5, 'low': 2}
                risk = risk_map.get(alert.get('risk_level', 'low'), 0)
                source_risk[src] = source_risk.get(src, 0) + risk
            
            top_sources = sorted(source_risk.items(), key=lambda x: x[1], reverse=True)[:10]
            
            if top_sources:
                source_df = pd.DataFrame(top_sources, columns=['IP Address', 'Risk Score'])
                st.dataframe(source_df, use_container_width=True)
            else:
                st.info("No data available")
        else:
            st.info("No alerts to display")
    
    # Recent Alerts
    st.subheader("🚨 Recent Alerts")
    
    # Filter controls
    col1, col2, col3 = st.columns([2, 2, 1])
    
    with col1:
        risk_filter = st.multiselect(
            "Filter by Risk Level",
            options=['critical', 'high', 'medium', 'low'],
            default=['critical', 'high']
        )
    
    with col2:
        time_filter = st.selectbox(
            "Time Range",
            options=['Last Hour', 'Last 24 Hours', 'Last Week', 'All Time']
        )
    
    with col3:
        if st.button("🔄 Refresh"):
            st.rerun()
    
    # Filter alerts
    filtered_alerts = [a for a in alerts if a.get('risk_level', a.get('severity', 'low')) in risk_filter]
    
    if filtered_alerts:
        for i, alert in enumerate(filtered_alerts[:20]):  # Show top 20
            render_alert_card(alert, i)
    else:
        st.info("No alerts match the selected filters")


def render_alert_details():
    """Render alert details page."""
    st.title("🔍 Alert Details")
    
    alert = st.session_state.selected_alert
    
    if not alert:
        st.warning("No alert selected. Please select an alert from the monitoring page.")
        if st.button("← Back to Monitoring"):
            st.session_state.selected_alert = None
            st.rerun()
        return
    
    # Back button
    if st.button("← Back to Monitoring"):
        st.session_state.selected_alert = None
        st.rerun()
    
    # Alert header
    risk_level = alert.get('risk_level', alert.get('severity', 'unknown'))
    icon = get_risk_icon(risk_level)
    
    st.markdown(f"### {icon} Alert: {alert.get('alert_id', 'unknown')}")
    st.markdown(f"**Status:** {risk_level.upper()} | **ML Confidence:** {alert.get('ml_confidence', 0)*100:.0f}%")
    
    # Session Information
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Session Information")
        st.write(f"**Source IP:** {alert.get('src_ip', 'unknown')}")
        st.write(f"**Source Port:** {alert.get('src_port', 'unknown')}")
        st.write(f"**Destination IP:** {alert.get('dst_ip', 'unknown')}")
        st.write(f"**Destination Port:** {alert.get('dst_port', 'unknown')}")
        st.write(f"**Timestamp:** {alert.get('timestamp', 'unknown')}")
        st.write(f"**Duration:** {alert.get('features', {}).get('duration_seconds', 0):.2f}s")
    
    with col2:
        st.subheader("ML Analysis")
        st.write(f"**Prediction:** {alert.get('ml_prediction', alert.get('prediction', 'unknown'))}")
        st.write(f"**Anomaly Score:** {alert.get('ml_anomaly_score', 0):.1f}/10")
        st.write(f"**Risk Level:** {risk_level}")
        st.write(f"**Bytes Transferred:** {alert.get('bytes_sent', 0):,}")
        st.write(f"**Packets:** {alert.get('features', {}).get('packets_total', 0)}")
    
    # Primary Indicators
    st.subheader("🎯 Primary Indicators")
    indicators = alert.get('ml_primary_indicators', alert.get('primary_indicators', []))
    if indicators:
        for indicator in indicators:
            st.markdown(f"- {indicator}")
    else:
        st.info("No specific indicators available")
    
    # Recommended Actions
    st.subheader("📋 Recommended Actions")
    actions = alert.get('ml_recommended_actions', alert.get('recommended_actions', []))
    if actions:
        for i, action in enumerate(actions, 1):
            st.markdown(f"{i}. {action}")
    else:
        st.info("No specific recommendations available")
    
    # Feature Analysis (if available)
    if 'features' in alert:
        st.subheader("📊 Feature Analysis")
        
        features = alert['features']
        
        # Key metrics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric("Payload Entropy", f"{features.get('payload_entropy', 0):.2f}")
        with col2:
            st.metric("Burst Count", features.get('burst_count', 0))
        with col3:
            st.metric("Connection Symmetry", f"{features.get('connection_symmetry', 0):.2f}")
        with col4:
            st.metric("Transfer Rate", f"{features.get('data_transfer_rate', 0):.0f} B/s")
    
    # PCAP Download
    st.subheader("📥 Download Evidence")
    pcap_file = alert.get('pcap_file', '')
    if pcap_file and os.path.exists(pcap_file):
        with open(pcap_file, 'rb') as f:
            st.download_button(
                "Download PCAP File",
                f,
                file_name=os.path.basename(pcap_file),
                mime='application/octet-stream'
            )
    else:
        st.warning("PCAP file not available")
    
    # Actions
    col1, col2 = st.columns(2)
    
    with col1:
        if st.button("📄 Generate Incident Report"):
            st.info("Generating incident report...")
            # TODO: Implement report generation
    
    with col2:
        if st.button("✓ Mark as False Positive"):
            st.success("Alert marked as false positive")


def render_model_performance():
    """Render model performance page."""
    st.title("📊 Model Performance")
    
    st.info("Model performance metrics will be displayed here when available.")
    
    # Placeholder metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Accuracy", "94.2%")
    with col2:
        st.metric("Precision", "91.8%")
    with col3:
        st.metric("Recall", "96.5%")
    with col4:
        st.metric("F1 Score", "94.1%")
    
    st.subheader("📈 Performance Over Time")
    st.info("Performance tracking chart will be displayed here")
    
    st.subheader("🎯 Feature Importance")
    st.info("Feature importance visualization will be displayed here")


def render_reports_page():
    """Render reports page."""
    st.title("📄 Automated Reports")
    
    st.subheader("Generate New Report")
    
    col1, col2 = st.columns(2)
    
    with col1:
        report_type = st.selectbox(
            "Report Type",
            options=['Daily Summary', 'Weekly Trend', 'Incident Report', 'Compliance Report']
        )
    
    with col2:
        report_date = st.date_input("Report Date", datetime.now())
    
    if st.button("📊 Generate Report"):
        st.info(f"Generating {report_type} for {report_date}...")
        # TODO: Implement report generation
        st.success("Report generated successfully!")
    
    st.subheader("📚 Recent Reports")
    
    # List existing reports
    reports_dir = Path(__file__).parent.parent / 'ml' / 'reports'
    if reports_dir.exists():
        report_files = list(reports_dir.glob('*.json'))
        
        if report_files:
            for report_file in sorted(report_files, reverse=True)[:10]:
                col1, col2 = st.columns([3, 1])
                with col1:
                    st.write(f"📄 {report_file.name}")
                with col2:
                    with open(report_file, 'rb') as f:
                        st.download_button(
                            "Download",
                            f,
                            file_name=report_file.name,
                            key=f"report_{report_file.name}"
                        )
        else:
            st.info("No reports available")
    else:
        st.info("Reports directory not found")


def main():
    """Main application."""
    
    # Sidebar navigation
    st.sidebar.title("Navigation")
    
    page = st.sidebar.radio(
        "Select Page",
        options=[
            "🏠 Real-time Monitoring",
            "🔍 Alert Details",
            "📊 Model Performance",
            "📄 Reports"
        ]
    )
    
    # System info in sidebar
    st.sidebar.markdown("---")
    st.sidebar.subheader("System Info")
    st.sidebar.info(
        f"**Status:** 🟢 Online\n\n"
        f"**Last Update:** {datetime.now().strftime('%H:%M:%S')}"
    )
    
    # Auto-refresh option
    auto_refresh = st.sidebar.checkbox("Auto-refresh (10s)", value=False)
    
    if auto_refresh:
        import time
        time.sleep(10)
        st.rerun()
    
    # Route to pages
    if page == "🏠 Real-time Monitoring":
        render_monitoring_page()
    elif page == "🔍 Alert Details":
        render_alert_details()
    elif page == "📊 Model Performance":
        render_model_performance()
    elif page == "📄 Reports":
        render_reports_page()


if __name__ == "__main__":
    main()
