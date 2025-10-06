# ML Pipeline Dockerfile
FROM python:3.9-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    libpcap-dev \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY ml/ /app/ml/
COPY monitor/ /app/monitor/

# Create necessary directories
RUN mkdir -p /app/models /app/reports /app/features /app/data /app/logs

# Set Python path
ENV PYTHONPATH=/app

# Default command
CMD ["python", "-u", "/app/ml/integration.py", "--help"]
