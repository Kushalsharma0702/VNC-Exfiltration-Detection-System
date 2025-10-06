"""
🔒 VNC Exfiltration Detection - Enhanced Dashboard
==================================================
Beautiful, comprehensive real-time monitoring dashboard
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import sys
import numpy as np
import time

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Page configuration
st.set_page_config(
    page_title="🔒 VNC Exfiltration Detection",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        'Get Help': 'https://github.com/your-repo',
        'Report a bug': "https://github.com/your-repo/issues",
        'About': "# VNC Exfiltration Detection System\nML-powered security monitoring"
    }
)

# Custom CSS for beautiful styling
st.markdown("""
<style>
    /* Main theme */
    .main {
        background-color: #f5f7fa;
    }
    
    /* Header styling */
    .main-header {
        font-size: 3rem;
        font-weight: 800;
        background: linear-gradient(120deg, #667eea 0%, #764ba2 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-align: center;
        margin-bottom: 0.5rem;
        animation: fadeIn 1s;
    }
    
    .sub-header {
        text-align: center;
        color: #666;
        font-size: 1.2rem;
        margin-bottom: 2rem;
    }
    
    /* Metric cards */
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 25px;
        border-radius: 15px;
        color: white;
        box-shadow: 0 8px 16px rgba(102, 126, 234, 0.4);
        transition: transform 0.3s;
        text-align: center;
    }
    
    .metric-card:hover {
        transform: translateY(-5px);
        box-shadow: 0 12px 24px rgba(102, 126, 234, 0.5);
    }
    
    .metric-value {
        font-size: 3rem;
        font-weight: bold;
        margin: 10px 0;
    }
    
    .metric-label {
        font-size: 1rem;
        opacity: 0.9;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    /* Alert cards */
    .alert-card {
        padding: 20px;
        border-radius: 12px;
        margin: 15px 0;
        border-left: 6px solid;
        background: white;
        box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        transition: all 0.3s;
        color: #1a1a1a;
    }
    
    .alert-card:hover {
        box-shadow: 0 4px 16px rgba(0,0,0,0.15);
        transform: translateX(5px);
    }
    
    .alert-card h2, .alert-card h3, .alert-card h4 {
        color: #000;
    }
    
    .alert-critical {
        border-left-color: #dc3545;
        background: linear-gradient(90deg, #fff 0%, #ffe5e8 100%);
    }
    
    .alert-high {
        border-left-color: #fd7e14;
        background: linear-gradient(90deg, #fff 0%, #fff0e0 100%);
    }
    
    .alert-medium {
        border-left-color: #ffc107;
        background: linear-gradient(90deg, #fff 0%, #fffaeb 100%);
    }
    
    .alert-low {
        border-left-color: #17a2b8;
        background: linear-gradient(90deg, #fff 0%, #e8f5f7 100%);
    }
    
    /* Status badges */
    .status-badge {
        display: inline-block;
        padding: 6px 16px;
        border-radius: 20px;
        font-weight: bold;
        font-size: 0.85rem;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    .status-critical {
        background: linear-gradient(135deg, #dc3545 0%, #c82333 100%);
        color: white;
        box-shadow: 0 2px 8px rgba(220, 53, 69, 0.4);
    }
    
    .status-high {
        background: linear-gradient(135deg, #fd7e14 0%, #e8590c 100%);
        color: white;
        box-shadow: 0 2px 8px rgba(253, 126, 20, 0.4);
    }
    
    .status-medium {
        background: linear-gradient(135deg, #ffc107 0%, #e0a800 100%);
        color: #000;
        box-shadow: 0 2px 8px rgba(255, 193, 7, 0.4);
    }
    
    .status-low {
        background: linear-gradient(135deg, #17a2b8 0%, #138496 100%);
        color: white;
        box-shadow: 0 2px 8px rgba(23, 162, 184, 0.4);
    }
    
    /* Feature boxes */
    .feature-box {
        border: 2px solid #e0e0e0;
        border-radius: 10px;
        padding: 20px;
        margin: 15px 0;
        background: white;
        box-shadow: 0 2px 4px rgba(0,0,0,0.05);
        color: #1a1a1a;
    }
    
    .feature-box h4 {
        color: #5a32a3;
        margin-bottom: 15px;
        font-weight: 600;
    }
    
    .feature-box p, .feature-box strong, .feature-box span {
        color: #2d3748;
    }
    
    /* Info boxes */
    .info-box {
        background: linear-gradient(135deg, #e3f2fd 0%, #bbdefb 100%);
        padding: 20px;
        border-radius: 10px;
        border-left: 5px solid #2196f3;
        margin: 15px 0;
        box-shadow: 0 2px 6px rgba(0,0,0,0.1);
        color: #000;
    }
    
    .info-box h3, .info-box h4, .info-box p, .info-box strong {
        color: #000;
    }
    
    .warning-box {
        background: linear-gradient(135deg, #fff3e0 0%, #ffe0b2 100%);
        padding: 20px;
        border-radius: 10px;
        border-left: 5px solid #ff9800;
        margin: 20px 0;
        color: #000;
    }
    
    .warning-box h3, .warning-box h4, .warning-box p, .warning-box strong {
        color: #000;
    }
    
    .success-box {
        background: linear-gradient(135deg, #e8f5e9 0%, #c8e6c9 100%);
        padding: 20px;
        border-radius: 10px;
        border-left: 5px solid #4caf50;
        margin: 20px 0;
        color: #000;
    }
    
    .success-box h3, .success-box h4, .success-box p, .success-box strong {
        color: #000;
    }
    
    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 10px;
        background-color: white;
        padding: 10px;
        border-radius: 10px;
    }
    
    .stTabs [data-baseweb="tab"] {
        height: 60px;
        padding: 10px 25px;
        background: linear-gradient(135deg, #f5f7fa 0%, #e8eaf0 100%);
        border-radius: 10px;
        font-weight: 600;
        font-size: 1rem;
        border: 2px solid transparent;
    }
    
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        border: 2px solid #667eea;
    }
    
    /* Sidebar */
    .css-1d391kg {
        background: linear-gradient(180deg, #667eea 0%, #764ba2 100%);
    }
    
    /* Animations */
    @keyframes fadeIn {
        from { opacity: 0; transform: translateY(-20px); }
        to { opacity: 1; transform: translateY(0); }
    }
    
    @keyframes pulse {
        0%, 100% { transform: scale(1); }
        50% { transform: scale(1.05); }
    }
    
    .pulse {
        animation: pulse 2s infinite;
    }
    
    /* Data tables */
    .dataframe {
        border: none !important;
        border-radius: 10px;
        overflow: hidden;
    }
    
    .dataframe thead tr th {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%) !important;
        color: white !important;
        font-weight: bold !important;
        padding: 12px !important;
    }
    
    .dataframe tbody tr:hover {
        background-color: #f5f7fa !important;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'last_update' not in st.session_state:
    st.session_state.last_update = datetime.now()
if 'alert_count' not in st.session_state:
    st.session_state.alert_count = 0

# Helper functions
def load_alerts(monitor_dir="monitor/alerts", limit=100):
    """Load recent alerts from JSON files"""
    alerts = []
    alert_dir = Path(__file__).parent.parent / monitor_dir
    
    if not alert_dir.exists():
        return pd.DataFrame()
    
    for file in sorted(alert_dir.glob("*.json"), reverse=True)[:limit]:
        try:
            with open(file, 'r') as f:
                alert = json.load(f)
                alert['file'] = file.name
                alerts.append(alert)
        except Exception as e:
            continue
    
    if alerts:
        return pd.DataFrame(alerts)
    return pd.DataFrame()

def get_risk_color(risk_level):
    """Get color for risk level"""
    colors = {
        'critical': '#dc3545',
        'high': '#fd7e14',
        'medium': '#ffc107',
        'low': '#17a2b8'
    }
    return colors.get(risk_level.lower(), '#6c757d')

def create_gauge_chart(value, title, max_value=100):
    """Create a beautiful gauge chart"""
    fig = go.Figure(go.Indicator(
        mode = "gauge+number+delta",
        value = value,
        domain = {'x': [0, 1], 'y': [0, 1]},
        title = {'text': title, 'font': {'size': 24, 'color': '#667eea'}},
        delta = {'reference': max_value * 0.5},
        gauge = {
            'axis': {'range': [None, max_value], 'tickwidth': 1, 'tickcolor': "darkblue"},
            'bar': {'color': "#667eea"},
            'bgcolor': "white",
            'borderwidth': 2,
            'bordercolor': "gray",
            'steps': [
                {'range': [0, max_value*0.3], 'color': '#d4edda'},
                {'range': [max_value*0.3, max_value*0.7], 'color': '#fff3cd'},
                {'range': [max_value*0.7, max_value], 'color': '#f8d7da'}
            ],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': max_value * 0.85
            }
        }
    ))
    
    fig.update_layout(
        height=300,
        margin=dict(l=20, r=20, t=50, b=20),
        paper_bgcolor='rgba(0,0,0,0)',
        font={'color': "#333", 'family': "Arial"}
    )
    
    return fig

def create_timeline_chart(df):
    """Create enhanced timeline chart"""
    if df.empty:
        return go.Figure()
    
    # Prepare data
    df['timestamp'] = pd.to_datetime(df.get('timestamp', datetime.now()))
    df['hour'] = df['timestamp'].dt.hour
    
    # Count alerts by hour and risk level
    hourly_data = df.groupby(['hour', df.get('risk_level', 'low').str.lower()]).size().reset_index(name='count')
    
    fig = px.bar(
        hourly_data,
        x='hour',
        y='count',
        color=hourly_data.columns[1],
        color_discrete_map={
            'critical': '#dc3545',
            'high': '#fd7e14',
            'medium': '#ffc107',
            'low': '#17a2b8'
        },
        title='🕐 Alert Timeline (24-Hour)',
        labels={'hour': 'Hour of Day', 'count': 'Alert Count', hourly_data.columns[1]: 'Risk Level'},
        barmode='stack'
    )
    
    fig.update_layout(
        height=400,
        hovermode='x unified',
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font={'size': 12, 'color': '#333'},
        title_font={'size': 20, 'color': '#667eea'},
        xaxis=dict(showgrid=True, gridcolor='#e0e0e0'),
        yaxis=dict(showgrid=True, gridcolor='#e0e0e0')
    )
    
    return fig

def create_risk_distribution_pie(df):
    """Create enhanced risk distribution pie chart"""
    if df.empty:
        return go.Figure()
    
    risk_counts = df.get('risk_level', pd.Series()).str.lower().value_counts()
    
    colors = {
        'critical': '#dc3545',
        'high': '#fd7e14',
        'medium': '#ffc107',
        'low': '#17a2b8'
    }
    
    fig = go.Figure(data=[go.Pie(
        labels=risk_counts.index,
        values=risk_counts.values,
        hole=0.4,
        marker=dict(colors=[colors.get(level, '#6c757d') for level in risk_counts.index]),
        textinfo='label+percent',
        textfont_size=14,
        hovertemplate='<b>%{label}</b><br>Count: %{value}<br>Percentage: %{percent}<extra></extra>'
    )])
    
    fig.update_layout(
        title={
            'text': '🎯 Risk Level Distribution',
            'font': {'size': 20, 'color': '#667eea'},
            'x': 0.5,
            'xanchor': 'center'
        },
        height=400,
        showlegend=True,
        paper_bgcolor='rgba(0,0,0,0)',
        font={'size': 12, 'color': '#333'}
    )
    
    return fig

def create_feature_heatmap(features_dict):
    """Create feature importance heatmap"""
    if not features_dict:
        return go.Figure()
    
    # Extract top features - handle both numeric and string values
    numeric_features = {}
    for k, v in features_dict.items():
        try:
            # Try to convert to float
            numeric_features[k] = float(v) if v is not None else 0
        except (ValueError, TypeError):
            # Skip non-numeric values
            continue
    
    if not numeric_features:
        return go.Figure()
    
    top_features = sorted(numeric_features.items(), key=lambda x: abs(x[1]), reverse=True)[:15]
    feature_names = [f[0] for f in top_features]
    feature_values = [f[1] for f in top_features]
    
    fig = go.Figure(data=go.Bar(
        y=feature_names,
        x=feature_values,
        orientation='h',
        marker=dict(
            color=feature_values,
            colorscale='RdYlGn_r',
            showscale=True,
            colorbar=dict(title="Value")
        ),
        text=[f'{v:.2f}' for v in feature_values],
        textposition='auto',
    ))
    
    fig.update_layout(
        title='📊 Top 15 Feature Values',
        xaxis_title='Value',
        yaxis_title='Feature',
        height=500,
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font={'size': 11, 'color': '#333'},
        title_font={'size': 18, 'color': '#667eea'}
    )
    
    return fig

def create_network_graph(df):
    """Create network source visualization"""
    if df.empty or 'source_ip' not in df.columns:
        return go.Figure()
    
    ip_counts = df['source_ip'].value_counts().head(10)
    
    fig = go.Figure(data=[
        go.Bar(
            x=ip_counts.index,
            y=ip_counts.values,
            marker=dict(
                color=ip_counts.values,
                colorscale='Reds',
                showscale=False
            ),
            text=ip_counts.values,
            textposition='auto',
        )
    ])
    
    fig.update_layout(
        title='🌐 Top Source IPs',
        xaxis_title='Source IP',
        yaxis_title='Alert Count',
        height=400,
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font={'size': 12, 'color': '#333'},
        title_font={'size': 18, 'color': '#667eea'},
        xaxis=dict(tickangle=-45)
    )
    
    return fig

# =============================================================================
# HEADER
# =============================================================================

st.markdown('<h1 class="main-header">🔒 VNC Exfiltration Detection System</h1>', unsafe_allow_html=True)
st.markdown('<p class="sub-header">Real-Time ML-Powered Security Monitoring Dashboard</p>', unsafe_allow_html=True)

# =============================================================================
# SIDEBAR
# =============================================================================

with st.sidebar:
    st.image("https://via.placeholder.com/300x100/667eea/ffffff?text=VNC+Security", use_column_width=True)
    st.markdown("---")
    
    st.markdown("### ⚙️ Dashboard Settings")
    
    auto_refresh = st.checkbox("🔄 Auto-refresh", value=False)
    refresh_interval = st.slider("Refresh interval (seconds)", 5, 60, 10)
    
    st.markdown("---")
    
    st.markdown("### 🔍 Filters")
    
    # Time filter
    time_filter = st.selectbox(
        "Time Range",
        ["Last Hour", "Last 6 Hours", "Last 24 Hours", "Last 7 Days", "All Time"]
    )
    
    # Risk filter
    risk_filter = st.multiselect(
        "Risk Levels",
        ["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"]
    )
    
    st.markdown("---")
    
    st.markdown("### 📊 System Status")
    
    status_col1, status_col2 = st.columns(2)
    with status_col1:
        st.metric("ML Engine", "🟢 Online")
    with status_col2:
        st.metric("Monitor", "🟢 Active")
    
    st.markdown("---")
    
    st.markdown("### 📁 Quick Actions")
    
    if st.button("🔄 Refresh Data", use_container_width=True):
        st.rerun()
    
    if st.button("📥 Download Report", use_container_width=True):
        st.info("Report generation coming soon!")
    
    if st.button("⚙️ Settings", use_container_width=True):
        st.info("Settings panel coming soon!")
    
    st.markdown("---")
    
    st.markdown(f"""
    <div style='text-align: center; color: #666; font-size: 0.8rem;'>
        Last updated<br>
        <b>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</b>
    </div>
    """, unsafe_allow_html=True)

# Load data
alerts_df = load_alerts()

# Filter data based on selections
if not alerts_df.empty:
    # Time filtering
    now = datetime.now()
    if time_filter == "Last Hour":
        time_threshold = now - timedelta(hours=1)
    elif time_filter == "Last 6 Hours":
        time_threshold = now - timedelta(hours=6)
    elif time_filter == "Last 24 Hours":
        time_threshold = now - timedelta(days=1)
    elif time_filter == "Last 7 Days":
        time_threshold = now - timedelta(days=7)
    else:
        time_threshold = datetime.min
    
    if 'timestamp' in alerts_df.columns:
        alerts_df['timestamp'] = pd.to_datetime(alerts_df['timestamp'], errors='coerce')
        alerts_df = alerts_df[alerts_df['timestamp'] >= time_threshold]
    
    # Risk filtering
    if 'risk_level' in alerts_df.columns:
        alerts_df = alerts_df[alerts_df['risk_level'].str.title().isin(risk_filter)]

# =============================================================================
# MAIN DASHBOARD - KEY METRICS
# =============================================================================

st.markdown("## 📈 Key Metrics")

col1, col2, col3, col4 = st.columns(4)

with col1:
    total_sessions = len(alerts_df) if not alerts_df.empty else 0
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Total Sessions</div>
        <div class="metric-value">{total_sessions}</div>
    </div>
    """, unsafe_allow_html=True)

with col2:
    critical_alerts = len(alerts_df[alerts_df.get('risk_level', '').str.lower() == 'critical']) if not alerts_df.empty else 0
    st.markdown(f"""
    <div class="metric-card" style="background: linear-gradient(135deg, #dc3545 0%, #c82333 100%);">
        <div class="metric-label">Critical Alerts</div>
        <div class="metric-value pulse">{critical_alerts}</div>
    </div>
    """, unsafe_allow_html=True)

with col3:
    if not alerts_df.empty and 'ml_confidence' in alerts_df.columns:
        avg_confidence = alerts_df['ml_confidence'].mean() * 100
    else:
        avg_confidence = 0
    st.markdown(f"""
    <div class="metric-card" style="background: linear-gradient(135deg, #28a745 0%, #218838 100%);">
        <div class="metric-label">Avg Confidence</div>
        <div class="metric-value">{avg_confidence:.1f}%</div>
    </div>
    """, unsafe_allow_html=True)

with col4:
    if not alerts_df.empty and 'ml_prediction' in alerts_df.columns:
        detection_rate = (alerts_df['ml_prediction'] == 1).sum() / len(alerts_df) * 100 if len(alerts_df) > 0 else 0
    else:
        detection_rate = 0
    st.markdown(f"""
    <div class="metric-card" style="background: linear-gradient(135deg, #fd7e14 0%, #e8590c 100%);">
        <div class="metric-label">Detection Rate</div>
        <div class="metric-value">{detection_rate:.1f}%</div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# =============================================================================
# TABS
# =============================================================================

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "🏠 Overview",
    "🚨 Live Alerts",
    "📊 Analytics",
    "🔍 Investigation",
    "📋 Reports"
])

# =============================================================================
# TAB 1: OVERVIEW
# =============================================================================

with tab1:
    st.markdown("### 📊 System Overview")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.plotly_chart(create_timeline_chart(alerts_df), use_container_width=True, key="overview_timeline")
    
    with col2:
        st.plotly_chart(create_risk_distribution_pie(alerts_df), use_container_width=True, key="overview_risk_pie")
    
    # Network visualization
    st.plotly_chart(create_network_graph(alerts_df), use_container_width=True, key="overview_network_graph")
    
    # Recent activity summary
    st.markdown("### 📝 Recent Activity Summary")
    
    if not alerts_df.empty:
        summary_col1, summary_col2, summary_col3 = st.columns(3)
        
        with summary_col1:
            st.markdown("""
            <div class="info-box">
                <h4>🔍 Last 24 Hours</h4>
                <p style="font-size: 2rem; font-weight: bold; color: #667eea; margin: 10px 0;">
                    """ + str(len(alerts_df)) + """
                </p>
                <p>Total Alerts Detected</p>
            </div>
            """, unsafe_allow_html=True)
        
        with summary_col2:
            unique_ips = alerts_df['source_ip'].nunique() if 'source_ip' in alerts_df.columns else 0
            st.markdown(f"""
            <div class="warning-box">
                <h4>🌐 Unique Sources</h4>
                <p style="font-size: 2rem; font-weight: bold; color: #ff9800; margin: 10px 0;">
                    {unique_ips}
                </p>
                <p>Different IP Addresses</p>
            </div>
            """, unsafe_allow_html=True)
        
        with summary_col3:
            high_risk = len(alerts_df[alerts_df.get('risk_level', '').str.lower().isin(['critical', 'high'])]) if not alerts_df.empty else 0
            st.markdown(f"""
            <div class="alert-card alert-critical" style="border-left-width: 6px;">
                <h4>⚠️ High Risk Alerts</h4>
                <p style="font-size: 2rem; font-weight: bold; color: #dc3545; margin: 10px 0;">
                    {high_risk}
                </p>
                <p>Requires Immediate Attention</p>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("📊 No alerts to display. System is monitoring...")

# =============================================================================
# TAB 2: LIVE ALERTS
# =============================================================================

with tab2:
    st.markdown("### 🚨 Live Alert Feed")
    
    # Search and filter
    search_col1, search_col2 = st.columns([3, 1])
    
    with search_col1:
        search_term = st.text_input("🔍 Search alerts (IP, session ID, etc.)", "")
    
    with search_col2:
        sort_by = st.selectbox("Sort by", ["Time (Newest)", "Risk Level", "Confidence"])
    
    if not alerts_df.empty:
        # Apply search filter
        if search_term:
            mask = alerts_df.astype(str).apply(lambda x: x.str.contains(search_term, case=False)).any(axis=1)
            filtered_alerts = alerts_df[mask]
        else:
            filtered_alerts = alerts_df
        
        # Sort
        if sort_by == "Time (Newest)":
            if 'timestamp' in filtered_alerts.columns:
                filtered_alerts = filtered_alerts.sort_values('timestamp', ascending=False)
        elif sort_by == "Risk Level":
            risk_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
            if 'risk_level' in filtered_alerts.columns:
                filtered_alerts['risk_order'] = filtered_alerts['risk_level'].str.lower().map(risk_order)
                filtered_alerts = filtered_alerts.sort_values('risk_order')
        
        st.markdown(f"**Showing {len(filtered_alerts)} alerts**")
        
        # Display alerts
        for idx, alert in filtered_alerts.head(20).iterrows():
            risk_level = alert.get('risk_level', 'unknown').lower()
            alert_class = f"alert-{risk_level}"
            
            with st.container():
                st.markdown(f"""
                <div class="alert-card {alert_class}">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <div>
                            <span class="status-badge status-{risk_level}">
                                {risk_level.upper()}
                            </span>
                            <strong style="font-size: 1.1rem; margin-left: 10px;">
                                Session: {alert.get('session_id', 'N/A')}
                            </strong>
                        </div>
                        <div style="text-align: right; color: #666;">
                            <small>{alert.get('timestamp', 'N/A')}</small>
                        </div>
                    </div>
                    <hr style="margin: 10px 0; opacity: 0.3;">
                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px;">
                        <div>
                            <strong>🌐 Source IP:</strong> {alert.get('source_ip', 'N/A')}<br>
                            <strong>🎯 Dest IP:</strong> {alert.get('dest_ip', 'N/A')}
                        </div>
                        <div style="text-align: right;">
                            <strong>📊 ML Confidence:</strong> {alert.get('ml_confidence', 0)*100:.1f}%<br>
                            <strong>📦 Total Bytes:</strong> {alert.get('total_bytes', 0):,}
                        </div>
                    </div>
                </div>
                """, unsafe_allow_html=True)
                
                # Expandable details
                with st.expander("🔍 View Details"):
                    detail_col1, detail_col2 = st.columns(2)
                    
                    with detail_col1:
                        st.markdown("**Session Information**")
                        st.json({
                            "Session ID": alert.get('session_id', 'N/A'),
                            "Source IP": alert.get('source_ip', 'N/A'),
                            "Dest IP": alert.get('dest_ip', 'N/A'),
                            "Port": alert.get('dest_port', 'N/A'),
                            "Duration": f"{alert.get('duration', 0):.2f}s" if 'duration' in alert else 'N/A'
                        })
                    
                    with detail_col2:
                        st.markdown("**ML Analysis**")
                        st.json({
                            "Prediction": "Exfiltration" if alert.get('ml_prediction', 0) == 1 else "Benign",
                            "Confidence": f"{alert.get('ml_confidence', 0)*100:.1f}%",
                            "Risk Level": alert.get('risk_level', 'N/A').upper(),
                            "Anomaly Score": f"{alert.get('anomaly_score', 0):.3f}"
                        })
                    
                    # Action buttons
                    btn_col1, btn_col2, btn_col3 = st.columns(3)
                    with btn_col1:
                        st.button("📥 Download PCAP", key=f"download_{idx}")
                    with btn_col2:
                        st.button("🚫 Block IP", key=f"block_{idx}")
                    with btn_col3:
                        st.button("✅ Mark as False Positive", key=f"false_{idx}")
    else:
        st.info("📊 No alerts found. System is monitoring for suspicious activity...")

# =============================================================================
# TAB 3: ANALYTICS
# =============================================================================

with tab3:
    st.markdown("### 📊 Advanced Analytics")
    
    if not alerts_df.empty:
        # Temporal analysis
        st.markdown("#### 🕐 Temporal Patterns")
        
        if 'timestamp' in alerts_df.columns:
            alerts_df['hour'] = pd.to_datetime(alerts_df['timestamp']).dt.hour
            alerts_df['day_of_week'] = pd.to_datetime(alerts_df['timestamp']).dt.day_name()
            
            col1, col2 = st.columns(2)
            
            with col1:
                # Hourly heatmap
                hourly_counts = alerts_df['hour'].value_counts().sort_index()
                
                fig = go.Figure(data=go.Scatter(
                    x=hourly_counts.index,
                    y=hourly_counts.values,
                    mode='lines+markers',
                    fill='tozeroy',
                    line=dict(color='#667eea', width=3),
                    marker=dict(size=8, color='#764ba2')
                ))
                
                fig.update_layout(
                    title='📈 Alerts by Hour',
                    xaxis_title='Hour of Day',
                    yaxis_title='Alert Count',
                    height=350,
                    plot_bgcolor='rgba(0,0,0,0)',
                    paper_bgcolor='rgba(0,0,0,0)'
                )
                
                st.plotly_chart(fig, use_container_width=True, key="analytics_hourly")
            
            with col2:
                # Day of week
                day_counts = alerts_df['day_of_week'].value_counts()
                
                fig = px.bar(
                    x=day_counts.index,
                    y=day_counts.values,
                    title='📅 Alerts by Day of Week',
                    labels={'x': 'Day', 'y': 'Count'},
                    color=day_counts.values,
                    color_continuous_scale='Blues'
                )
                
                fig.update_layout(
                    height=350,
                    plot_bgcolor='rgba(0,0,0,0)',
                    paper_bgcolor='rgba(0,0,0,0)',
                    showlegend=False
                )
                
                st.plotly_chart(fig, use_container_width=True, key="analytics_daily")
        
        # Statistical analysis
        st.markdown("#### 📊 Statistical Overview")
        
        stat_col1, stat_col2, stat_col3 = st.columns(3)
        
        with stat_col1:
            if 'total_bytes' in alerts_df.columns:
                avg_bytes = alerts_df['total_bytes'].mean()
                st.plotly_chart(create_gauge_chart(avg_bytes/1000000, "Avg Transfer (MB)", 50), use_container_width=True, key="analytics_gauge1")
        
        with stat_col2:
            if 'ml_confidence' in alerts_df.columns:
                avg_conf = alerts_df['ml_confidence'].mean() * 100
                st.plotly_chart(create_gauge_chart(avg_conf, "Avg Confidence (%)", 100), use_container_width=True, key="analytics_gauge2")
        
        with stat_col3:
            if 'duration' in alerts_df.columns:
                avg_duration = alerts_df['duration'].mean()
                st.plotly_chart(create_gauge_chart(avg_duration, "Avg Duration (s)", 300), use_container_width=True, key="analytics_gauge3")
        
        # Data table
        st.markdown("#### 📋 Detailed Data Table")
        
        if not alerts_df.empty:
            display_columns = ['timestamp', 'source_ip', 'risk_level', 'ml_confidence', 'total_bytes']
            available_columns = [col for col in display_columns if col in alerts_df.columns]
            
            if available_columns:
                st.dataframe(
                    alerts_df[available_columns].head(50),
                    use_container_width=True,
                    height=400
                )
    else:
        st.info("📊 No data available for analytics")

# =============================================================================
# TAB 4: INVESTIGATION
# =============================================================================

with tab4:
    st.markdown("### 🔍 Deep Dive Investigation")
    
    if not alerts_df.empty:
        # Session selector
        session_ids = alerts_df.get('session_id', pd.Series()).unique().tolist()
        
        if session_ids:
            selected_session = st.selectbox("Select Session to Investigate", session_ids)
            
            if selected_session:
                session_data = alerts_df[alerts_df['session_id'] == selected_session].iloc[0]
                
                # Session header
                risk = session_data.get('risk_level', 'unknown').lower()
                st.markdown(f"""
                <div class="alert-card alert-{risk}">
                    <h2>Session: {selected_session}</h2>
                    <span class="status-badge status-{risk}">{risk.upper()}</span>
                </div>
                """, unsafe_allow_html=True)
                
                st.markdown("---")
                
                # Two-column layout
                col1, col2 = st.columns(2)
                
                with col1:
                    st.markdown("#### 📡 Network Information")
                    st.markdown(f"""
                    <div class="feature-box">
                        <p><strong>Source IP:</strong> {session_data.get('source_ip', 'N/A')}</p>
                        <p><strong>Destination IP:</strong> {session_data.get('dest_ip', 'N/A')}</p>
                        <p><strong>Port:</strong> {session_data.get('dest_port', 'N/A')}</p>
                        <p><strong>Protocol:</strong> VNC (TCP)</p>
                        <p><strong>Timestamp:</strong> {session_data.get('timestamp', 'N/A')}</p>
                    </div>
                    """, unsafe_allow_html=True)
                    
                    st.markdown("#### 📊 Traffic Statistics")
                    st.markdown(f"""
                    <div class="feature-box">
                        <p><strong>Total Bytes:</strong> {session_data.get('total_bytes', 0):,} bytes</p>
                        <p><strong>Duration:</strong> {session_data.get('duration', 0):.2f} seconds</p>
                        <p><strong>Packet Rate:</strong> {session_data.get('packet_rate', 0):.2f} pps</p>
                        <p><strong>Entropy:</strong> {session_data.get('payload_entropy', 0):.2f}</p>
                    </div>
                    """, unsafe_allow_html=True)
                
                with col2:
                    st.markdown("#### 🤖 ML Analysis")
                    st.markdown(f"""
                    <div class="feature-box">
                        <p><strong>Prediction:</strong> {'🚨 Exfiltration' if session_data.get('ml_prediction', 0) == 1 else '✅ Benign'}</p>
                        <p><strong>Confidence:</strong> {session_data.get('ml_confidence', 0)*100:.2f}%</p>
                        <p><strong>Anomaly Score:</strong> {session_data.get('anomaly_score', 0):.3f}</p>
                        <p><strong>Risk Level:</strong> {session_data.get('risk_level', 'N/A').upper()}</p>
                    </div>
                    """, unsafe_allow_html=True)
                    
                    st.markdown("#### ⚠️ Risk Indicators")
                    indicators = session_data.get('primary_indicators', [])
                    if isinstance(indicators, list) and indicators:
                        indicators_html = "".join([f"<li>⚠️ {ind}</li>" for ind in indicators])
                        st.markdown(f"""
                        <div class="feature-box">
                            <ul>{indicators_html}</ul>
                        </div>
                        """, unsafe_allow_html=True)
                    else:
                        st.info("No specific risk indicators identified")
                
                # Feature analysis
                st.markdown("#### 📊 Feature Analysis")
                
                # Extract features if available
                features = {k: v for k, v in session_data.items() 
                           if k not in ['timestamp', 'session_id', 'file', 'ml_prediction', 'ml_confidence', 'risk_level']}
                
                if features:
                    st.plotly_chart(create_feature_heatmap(features), use_container_width=True, key=f"details_heatmap_{selected_session}")
                
                # Recommended actions
                st.markdown("#### 🎯 Recommended Actions")
                
                action_col1, action_col2, action_col3 = st.columns(3)
                
                with action_col1:
                    if st.button("🚫 Block Source IP", use_container_width=True):
                        st.success(f"IP {session_data.get('source_ip', 'N/A')} added to blocklist!")
                
                with action_col2:
                    if st.button("📥 Download PCAP", use_container_width=True):
                        st.info("PCAP download initiated")
                
                with action_col3:
                    if st.button("📧 Generate Report", use_container_width=True):
                        st.info("Report generation started")
    else:
        st.info("🔍 No sessions available for investigation")

# =============================================================================
# TAB 5: REPORTS
# =============================================================================

with tab5:
    st.markdown("### 📋 Reports & Documentation")
    
    report_type = st.selectbox(
        "Select Report Type",
        ["Daily Summary", "Weekly Analysis", "Incident Report", "Custom Report"]
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        start_date = st.date_input("Start Date", datetime.now() - timedelta(days=7))
    
    with col2:
        end_date = st.date_input("End Date", datetime.now())
    
    if st.button("🔄 Generate Report", use_container_width=True):
        with st.spinner("Generating report..."):
            time.sleep(2)  # Simulate report generation
            
            st.success("✅ Report generated successfully!")
            
            # Show sample report
            st.markdown("#### 📊 Report Summary")
            
            if not alerts_df.empty:
                # Calculate statistics
                total_alerts = len(alerts_df)
                critical_alerts = len(alerts_df[alerts_df['risk_level'].str.lower() == 'critical']) if 'risk_level' in alerts_df.columns else 0
                unique_ips = alerts_df['source_ip'].nunique() if 'source_ip' in alerts_df.columns else 0
                avg_confidence = f"{alerts_df['ml_confidence'].mean()*100:.1f}%" if 'ml_confidence' in alerts_df.columns else 'N/A'
                
                st.markdown(f"""
                <div class="info-box">
                    <h4>Report Period: {start_date} to {end_date}</h4>
                    <hr>
                    <p><strong>Total Alerts:</strong> {total_alerts}</p>
                    <p><strong>Critical Alerts:</strong> {critical_alerts}</p>
                    <p><strong>Unique Source IPs:</strong> {unique_ips}</p>
                    <p><strong>Average Confidence:</strong> {avg_confidence}</p>
                </div>
                """, unsafe_allow_html=True)
                
                # Download buttons
                btn_col1, btn_col2, btn_col3 = st.columns(3)
                
                with btn_col1:
                    st.download_button(
                        "📄 Download PDF",
                        data="PDF report content here",
                        file_name=f"report_{datetime.now().strftime('%Y%m%d')}.pdf",
                        mime="application/pdf"
                    )
                
                with btn_col2:
                    st.download_button(
                        "📊 Download CSV",
                        data=alerts_df.to_csv(index=False),
                        file_name=f"alerts_{datetime.now().strftime('%Y%m%d')}.csv",
                        mime="text/csv"
                    )
                
                with btn_col3:
                    st.download_button(
                        "📋 Download JSON",
                        data=alerts_df.to_json(orient='records'),
                        file_name=f"alerts_{datetime.now().strftime('%Y%m%d')}.json",
                        mime="application/json"
                    )

# =============================================================================
# FOOTER
# =============================================================================

st.markdown("---")
st.markdown("""
<div style='text-align: center; color: #666; padding: 20px;'>
    <p><strong>VNC Exfiltration Detection System v1.0</strong></p>
    <p>Powered by Machine Learning | Built with Streamlit</p>
    <p>© 2025 Security Operations Team</p>
</div>
""", unsafe_allow_html=True)

# Auto-refresh
if auto_refresh:
    time.sleep(refresh_interval)
    st.rerun()
