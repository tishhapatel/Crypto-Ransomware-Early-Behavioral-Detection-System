# Endpoint Agent

## Install
```powershell
cd endpoint_agent
pip install -r requirements.txt
```

## Run
```powershell
$env:API_BASE="http://localhost:8000"
$env:AGENT_USERNAME="admin"
$env:AGENT_PASSWORD="admin123"
$env:MONITOR_PATH="C:\Users\Public"
python agent.py
```

## Linux
```bash
cd endpoint_agent
pip install -r requirements.txt
API_BASE="http://localhost:8000" AGENT_USERNAME=admin AGENT_PASSWORD=admin123 MONITOR_PATH="/tmp" python agent.py
```
