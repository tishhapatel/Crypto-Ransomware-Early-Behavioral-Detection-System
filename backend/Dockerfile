FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential libpq-dev curl && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY train_model.py .

# Volume-mount point — pre-trained model will be stored here and persisted
RUN mkdir -p /app/models

# Train the model at build time so the image is self-contained.
# In Docker Compose the /app/models dir is a named volume, so the
# trained model persists across container restarts.
RUN python train_model.py

EXPOSE 8001

# Gunicorn + Uvicorn workers for production (no --reload flag)
CMD ["gunicorn", "app.main:app", \
    "-k", "uvicorn.workers.UvicornWorker", \
    "--workers", "4", \
    "--bind", "0.0.0.0:8001", \
    "--timeout", "120", \
    "--access-logfile", "-", \
    "--error-logfile", "-"]
