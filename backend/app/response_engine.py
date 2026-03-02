from typing import Tuple
import psutil
from app.database import SessionLocal
from app.models import ResponseAction
from datetime import datetime

def _log(pid: int | None, action: str, result: str, error: str | None = None):
    db = SessionLocal()
    try:
        db.add(ResponseAction(pid=pid, action=action, result=result, error=error, timestamp=datetime.utcnow()))
        db.commit()
    finally:
        db.close()

def kill_process(pid: int) -> Tuple[bool, str]:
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

