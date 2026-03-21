$ErrorActionPreference = "Stop"
cd $PSScriptRoot
python agent_service.py install
python agent_service.py start
Write-Output "Service installed and started"
