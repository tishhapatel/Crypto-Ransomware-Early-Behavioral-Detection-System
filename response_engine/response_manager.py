"""
Enhanced Response Engine
========================
Production-grade response actions with:
- Suspend → Analyze → Terminate workflow
- Process safety validation (protected process list)
- Impact assessment before execution
- Response action audit log
- Rollback capability for quarantined files
"""

import os
import shutil
import subprocess
import platform
import time
import json
import logging
import psutil
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

# System-critical processes that MUST NOT be killed
PROTECTED_PROCESSES = {
    "system", "system idle process", "csrss.exe", "smss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "taskhost.exe",
    "conhost.exe", "spoolsv.exe", "ntoskrnl.exe",
}

# Audit log for all response actions
_audit_log: List[Dict[str, Any]] = []
_quarantine_manifest: Dict[str, Dict[str, Any]] = {}

QUARANTINE_DIR = os.getenv("QUARANTINE_DIR", os.path.join(os.path.dirname(__file__), "quarantine"))


class ResponseManager:
    """Production-grade incident response manager."""

    def __init__(self, quarantine_dir: str = QUARANTINE_DIR):
        self.quarantine_dir = quarantine_dir
        os.makedirs(quarantine_dir, exist_ok=True)

    # ── Process Actions ───────────────────────────────────────────────

    def suspend_process(self, pid: int) -> Dict[str, Any]:
        """Suspend a process for analysis (reversible). Step 1 of response."""
        result = self._validate_process(pid)
        if result.get("blocked"):
            return result

        try:
            proc = psutil.Process(pid)
            proc.suspend()
            result = {
                "action": "suspend",
                "pid": pid,
                "name": proc.name(),
                "success": True,
                "reversible": True,
                "message": f"Process {pid} ({proc.name()}) suspended for analysis",
            }
        except psutil.NoSuchProcess:
            result = {"action": "suspend", "pid": pid, "success": False, "error": "Process not found"}
        except psutil.AccessDenied:
            result = {"action": "suspend", "pid": pid, "success": False, "error": "Access denied"}
        except Exception as e:
            result = {"action": "suspend", "pid": pid, "success": False, "error": str(e)}

        self._log_action(result)
        return result

    def resume_process(self, pid: int) -> Dict[str, Any]:
        """Resume a suspended process (rollback)."""
        try:
            proc = psutil.Process(pid)
            proc.resume()
            result = {
                "action": "resume",
                "pid": pid,
                "name": proc.name(),
                "success": True,
                "message": f"Process {pid} resumed",
            }
        except Exception as e:
            result = {"action": "resume", "pid": pid, "success": False, "error": str(e)}

        self._log_action(result)
        return result

    def terminate_process(self, pid: int, force: bool = False) -> Dict[str, Any]:
        """
        Terminate a process. By default, attempts graceful termination first.
        If force=True, kills immediately.
        """
        result = self._validate_process(pid)
        if result.get("blocked"):
            return result

        try:
            proc = psutil.Process(pid)
            name = proc.name()

            if force:
                proc.kill()
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except psutil.TimeoutExpired:
                    proc.kill()

            result = {
                "action": "terminate",
                "pid": pid,
                "name": name,
                "success": True,
                "forced": force,
                "message": f"Process {pid} ({name}) terminated",
            }
        except psutil.NoSuchProcess:
            result = {"action": "terminate", "pid": pid, "success": False, "error": "Process not found"}
        except Exception as e:
            result = {"action": "terminate", "pid": pid, "success": False, "error": str(e)}

        self._log_action(result)
        return result

    def suspend_analyze_terminate(self, pid: int) -> Dict[str, Any]:
        """
        Full response workflow: Suspend → Analyze → Terminate.
        The safest approach for handling suspicious processes.
        """
        # Step 1: Suspend
        suspend_result = self.suspend_process(pid)
        if not suspend_result.get("success"):
            return {"workflow": "suspend_analyze_terminate", "steps": [suspend_result], "final": "failed_at_suspend"}

        # Step 2: Analyze (gather evidence while suspended)
        analysis = self._analyze_process(pid)

        # Step 3: Terminate
        terminate_result = self.terminate_process(pid, force=True)

        return {
            "workflow": "suspend_analyze_terminate",
            "steps": [suspend_result, analysis, terminate_result],
            "final": "completed" if terminate_result.get("success") else "partial",
        }

    # ── File Actions ──────────────────────────────────────────────────

    def quarantine_file(self, file_path: str) -> Dict[str, Any]:
        """Move a file to quarantine with metadata for potential rollback."""
        try:
            if not os.path.exists(file_path):
                return {"action": "quarantine", "success": False, "error": "File not found"}

            file_name = os.path.basename(file_path)
            timestamp = int(time.time())
            quarantine_name = f"{timestamp}_{file_name}.quarantined"
            dest = os.path.join(self.quarantine_dir, quarantine_name)

            # Save metadata for rollback
            metadata = {
                "original_path": file_path,
                "quarantine_path": dest,
                "quarantined_at": timestamp,
                "file_size": os.path.getsize(file_path),
            }

            shutil.move(file_path, dest)
            # Remove execute permissions
            try:
                os.chmod(dest, 0o600)
            except Exception:
                pass

            _quarantine_manifest[quarantine_name] = metadata

            result = {
                "action": "quarantine",
                "file_path": file_path,
                "quarantine_path": dest,
                "success": True,
                "reversible": True,
                "message": f"File quarantined: {file_path} → {dest}",
            }
        except Exception as e:
            result = {"action": "quarantine", "file_path": file_path, "success": False, "error": str(e)}

        self._log_action(result)
        return result

    def restore_from_quarantine(self, quarantine_name: str) -> Dict[str, Any]:
        """Restore a quarantined file to its original location."""
        metadata = _quarantine_manifest.get(quarantine_name)
        if not metadata:
            return {"action": "restore", "success": False, "error": "Quarantine entry not found"}

        try:
            shutil.move(metadata["quarantine_path"], metadata["original_path"])
            del _quarantine_manifest[quarantine_name]

            result = {
                "action": "restore",
                "original_path": metadata["original_path"],
                "success": True,
                "message": f"File restored: {metadata['original_path']}",
            }
        except Exception as e:
            result = {"action": "restore", "success": False, "error": str(e)}

        self._log_action(result)
        return result

    # ── Network Actions ───────────────────────────────────────────────

    def block_ip(self, ip_address: str) -> Dict[str, Any]:
        """Block an IP address via system firewall."""
        try:
            if platform.system().lower() == "windows":
                cmd = f'netsh advfirewall firewall add rule name="EDR_Block_{ip_address}" dir=in action=block remoteip={ip_address}'
                subprocess.call(cmd, shell=True, timeout=10)
            else:
                subprocess.call(["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"], timeout=10)

            result = {"action": "block_ip", "ip": ip_address, "success": True, "reversible": True}
        except Exception as e:
            result = {"action": "block_ip", "ip": ip_address, "success": False, "error": str(e)}

        self._log_action(result)
        return result

    def isolate_endpoint(self) -> Dict[str, Any]:
        """Full network isolation of this endpoint."""
        try:
            if platform.system().lower() == "windows":
                for iface in ["Wi-Fi", "Ethernet", "Ethernet 2"]:
                    try:
                        subprocess.call(
                            ["netsh", "interface", "set", "interface", f'name="{iface}"', "admin=disabled"],
                            timeout=5
                        )
                    except Exception:
                        pass
            else:
                subprocess.call(["ip", "link", "set", "down", "dev", "eth0"], timeout=5)

            result = {"action": "isolate", "success": True, "message": "Endpoint isolated from network"}
        except Exception as e:
            result = {"action": "isolate", "success": False, "error": str(e)}

        self._log_action(result)
        return result

    # ── Impact Assessment ─────────────────────────────────────────────

    def assess_impact(self, pid: int) -> Dict[str, Any]:
        """Assess the potential impact of taking response action on a process."""
        try:
            proc = psutil.Process(pid)
            name = proc.name().lower()
            children = proc.children(recursive=True)
            connections = proc.net_connections() if hasattr(proc, 'net_connections') else []

            is_protected = name in PROTECTED_PROCESSES
            child_count = len(children)

            risk_level = "low"
            if is_protected:
                risk_level = "critical"
            elif child_count > 5:
                risk_level = "high"
            elif len(connections) > 10:
                risk_level = "medium"

            return {
                "pid": pid,
                "name": proc.name(),
                "is_protected": is_protected,
                "child_processes": child_count,
                "open_connections": len(connections),
                "impact_risk": risk_level,
                "recommendation": "DO NOT KILL" if is_protected else "safe_to_terminate",
                "children": [{"pid": c.pid, "name": c.name()} for c in children[:10]],
            }
        except psutil.NoSuchProcess:
            return {"pid": pid, "error": "Process not found"}
        except Exception as e:
            return {"pid": pid, "error": str(e)}

    # ── Audit & Stats ─────────────────────────────────────────────────

    def get_audit_log(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Return recent response action audit log."""
        return _audit_log[-limit:]

    def get_quarantine_list(self) -> List[Dict[str, Any]]:
        """Return all quarantined files."""
        return list(_quarantine_manifest.values())

    def execute_response(self, action_plan: dict) -> Dict[str, Any]:
        """Legacy-compatible response executor."""
        results = {}
        if "terminate_pid" in action_plan:
            results["terminate"] = self.terminate_process(action_plan["terminate_pid"])
        if "suspend_pid" in action_plan:
            results["suspend"] = self.suspend_process(action_plan["suspend_pid"])
        if "quarantine_file" in action_plan:
            results["quarantine"] = self.quarantine_file(action_plan["quarantine_file"])
        if "block_ip" in action_plan:
            results["block_ip"] = self.block_ip(action_plan["block_ip"])
        if action_plan.get("isolate_endpoint"):
            results["isolate"] = self.isolate_endpoint()
        return results

    # ── Internal Helpers ──────────────────────────────────────────────

    def _validate_process(self, pid: int) -> Dict[str, Any]:
        """Check if a process is safe to act upon."""
        try:
            proc = psutil.Process(pid)
            name = proc.name().lower()
            if name in PROTECTED_PROCESSES:
                result = {
                    "action": "validate",
                    "pid": pid,
                    "name": proc.name(),
                    "blocked": True,
                    "success": False,
                    "error": f"Process '{proc.name()}' is system-critical and protected from response actions",
                }
                self._log_action(result)
                return result
        except psutil.NoSuchProcess:
            return {"blocked": False}
        except Exception:
            pass
        return {"blocked": False}

    def _analyze_process(self, pid: int) -> Dict[str, Any]:
        """Gather forensic data from a suspended process."""
        try:
            proc = psutil.Process(pid)
            return {
                "action": "analyze",
                "pid": pid,
                "name": proc.name(),
                "cmdline": proc.cmdline(),
                "cwd": proc.cwd() if hasattr(proc, "cwd") else None,
                "open_files": [f.path for f in (proc.open_files() or [])[:20]],
                "connections": len(proc.net_connections() if hasattr(proc, "net_connections") else []),
                "memory_mb": round(proc.memory_info().rss / (1024 * 1024), 1),
                "cpu_percent": proc.cpu_percent(interval=0.5),
                "children": [c.pid for c in proc.children()],
            }
        except Exception as e:
            return {"action": "analyze", "pid": pid, "error": str(e)}

    @staticmethod
    def _log_action(result: Dict[str, Any]):
        """Log a response action to the audit trail."""
        entry = {
            "timestamp": time.time(),
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S"),
            **result,
        }
        _audit_log.append(entry)
        if len(_audit_log) > 1000:
            _audit_log.pop(0)
        logger.info(f"Response action: {json.dumps(entry, default=str)}")
