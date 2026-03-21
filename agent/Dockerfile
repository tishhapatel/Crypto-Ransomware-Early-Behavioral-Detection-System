FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends gcc && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY agent.py /app/agent.py
ENV API_BASE=http://backend:8001
ENV MONITOR_PATH=/tmp
ENV INTERVAL_SEC=5
CMD ["python", "/app/agent.py"]
