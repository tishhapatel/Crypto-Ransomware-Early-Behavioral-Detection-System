from typing import Tuple
import psutil
import logging
from app.database import SessionLocal
from app.models import ResponseAction
from datetime import datetime

logger = logging.getLogger(__name__)

# Enterprise Hardening: Safe Response Framework
CRITICAL_PROCESS_ALLOWLIST = {
    "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", 
    "lsass.exe", "services.exe", "explorer.exe", "system"
}
SAFE_MODE_ENABLED = True # If True, don't execute destructive responses, just log/alert

def _log(pid: int | None, action: str, result: str, error: str | None = None):
    db = SessionLocal()
    try:
        db.add(ResponseAction(pid=pid, action=action, result=result, error=error, timestamp=datetime.utcnow()))
        db.commit()
    finally:
        db.close()

def _check_safety(pid: int) -> Tuple[bool, str]:
    """Check if the process is safe to terminate/suspend."""
    try:
        p = psutil.Process(pid)
        pname = p.name().lower()
        if pname in CRITICAL_PROCESS_ALLOWLIST:
            return False, f"Process {pname} is in critical allowlist"
        if SAFE_MODE_ENABLED:
            return False, "Safe Mode is enabled, action blocked"
        return True, ""
    except psutil.NoSuchProcess:
        return False, "Process not found"
    except Exception as e:
        return False, f"Safety check error: {e}"

def kill_process(pid: int) -> Tuple[bool, str]:
    safe, msg = _check_safety(pid)
    if not safe:
        _log(pid, "kill_blocked", "blocked_by_safety_framework", msg)
        return False, f"Action blocked by Safety Framework: {msg}"
        
    try:
        p = psutil.Process(pid)
        p.terminate()
        p.wait(timeout=5)
        _log(pid, "kill", "terminated")
        return True, "terminated"
    except Exception as e:
        _log(pid, "kill", "error", str(e))
        return False, str(e)

def suspend_process(pid: int) -> Tuple[bool, str]:
    safe, msg = _check_safety(pid)
    if not safe:
        _log(pid, "suspend_blocked", "blocked_by_safety_framework", msg)
        return False, f"Action blocked by Safety Framework: {msg}"

    try:
        p = psutil.Process(pid)
        p.suspend()
        _log(pid, "suspend", "suspended")
        return True, "suspended"
    except Exception as e:
        _log(pid, "suspend", "error", str(e))
        return False, str(e)

def isolate_machine(dry_run: bool = True) -> Tuple[bool, str]:
    # In production, this could disable NICs or apply firewall rules.
    # Here, we log the action to ensure auditability without breaking the host.
    try:
        if dry_run:
            _log(None, "isolate", "dry_run")
            return True, "isolation (dry run)"
        else:
            _log(None, "isolate", "not_implemented")
            return False, "not implemented"
    except Exception as e:
        _log(None, "isolate", "error", str(e))
        return False, str(e)

