# Dashboard Dockerfile
FROM python:3.9-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt streamlit

# Copy application code
COPY dashboard/ /app/dashboard/
COPY ml/ /app/ml/

# Create data directories
RUN mkdir -p /app/data/alerts /app/data/pcap /app/data/reports /app/data/models

# Expose Streamlit port
EXPOSE 8501

# Set Python path
ENV PYTHONPATH=/app

# Health check
HEALTHCHECK CMD curl --fail http://localhost:8501/_stcore/health || exit 1

# Default command
CMD ["streamlit", "run", "/app/dashboard/app.py"]
