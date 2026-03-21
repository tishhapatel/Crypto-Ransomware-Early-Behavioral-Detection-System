$ErrorActionPreference = "Stop"
cd $PSScriptRoot
python -m pip install -r requirements.txt
pyinstaller --noconsole --onefile agent.py -n ransomware-agent
pyinstaller --noconsole --onefile agent_service.py -n ransomware-agent-service
Write-Output "Build complete"
