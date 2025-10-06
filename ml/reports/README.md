# Reports Directory

This directory stores generated reports.

## Report Types

### 1. Incident Reports
- Format: `incident_YYYYMMDD_HHMMSS.json`, `.html`
- Generated when high/critical alerts are detected
- Contains: Executive summary, technical details, IOCs, recommendations

### 2. Daily Summary Reports
- Format: `daily_YYYY-MM-DD.json`, `.html`, `.pdf`
- Generated automatically at 8:00 AM
- Contains: Statistics, alert breakdown, trends, recommendations

### 3. Weekly Trend Reports
- Format: `weekly_YYYY-MM-DD.json`, `.html`, `.pdf`
- Generated every Monday at 9:00 AM
- Contains: Week overview, key incidents, pattern analysis, security posture

### 4. Model Performance Reports
- Format: `model_performance_vX.Y.Z.json`, `.html`
- Generated after model training or on-demand
- Contains: Metrics, feature importance, error analysis, drift detection

## Report Structure Example

```json
{
  "report_id": "incident_20251007_143522",
  "report_type": "incident",
  "timestamp": "2025-10-07T14:35:22Z",
  "severity": "high",
  "executive_summary": "...",
  "technical_details": {...},
  "iocs": [...],
  "recommendations": [...]
}
```

## Retention Policy

- Incident reports: 365 days
- Daily reports: 90 days
- Weekly reports: 365 days
- Model reports: All versions

Configure in `ml/config/production.yaml`:
```yaml
storage:
  reports_retention_days: 365
```
