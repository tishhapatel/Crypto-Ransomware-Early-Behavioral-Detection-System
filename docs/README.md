# AI Ransomware Platform

A comprehensive, scalable endpoint detection and response platform focused on ransomware.

## Architecture

The platform is structured into several core components:

- **agent/**: Endpoint Telemetry Agent for collecting system activity data.
- **backend/**: FastAPI backend for handling telemetry, alerts, and management.
- **ml_engine/**: Machine Learning Engine for ransomware classification and behavioral detection.
- **detection_engine/**: Behavioral Detection Engine using rules and heuristics.
- **response_engine/**: Automated Response Engine to isolate endpoints and stop attacks.
- **telemetry_pipeline/**: Kafka/Redis-based event stream handling.
- **dashboard/**: SOC Dashboard built with React/Vite for visualizing threats.
- **database/**: Postgres and SQLite configurations.
- **docker/**: Containerization and deployment scripts.
- **docs/**: Project documentation.
- **config/**: Centralized YAML configuration files.

## Getting Started

1. Set up the `.env` file from the provided template.
2. Review configurations in `config/config.yaml`.
3. Use Docker Compose in `docker/docker-compose.yml` to spin up the infrastructure.
