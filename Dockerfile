# Dockerfile — create virtualenv inside container (Python 3.12)
FROM python:3.12-slim
LABEL maintainer="Pranav R"

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
WORKDIR /app

# runtime deps (small)
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Copy only requirements first (cache friendly)
COPY requirements.txt .

# Create venv inside image and install deps into it
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip \
 && /opt/venv/bin/pip install -r requirements.txt

# Ensure venv's bin is first on PATH so python/pip/gunicorn come from venv
ENV PATH="/opt/venv/bin:${PATH}"

# Copy application files
COPY . .

# Expose flask port
EXPOSE 5000

# Basic healthcheck (optional)
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD curl -f http://127.0.0.1:5000/ || exit 1

# Start using gunicorn (app.py must provide `app`)
CMD ["gunicorn", "-w", "4", "-b", "0.0.0.0:5000", "app:app"]

