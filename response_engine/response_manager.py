import os
import subprocess
import platform
import logging
import psutil

logger = logging.getLogger(__name__)

class ResponseManager:
    def __init__(self):
        pass

    def terminate_process(self, pid: int):
        try:
            proc = psutil.Process(pid)
            proc.kill()
            logger.info(f"Terminated process {pid}")
            return True
        except Exception as e:
            logger.error(f"Failed to terminate process {pid}: {e}")
            return False

    def quarantine_file(self, file_path: str, quarantine_dir: str = "/quarantine"):
        try:
            if not os.path.exists(quarantine_dir):
                os.makedirs(quarantine_dir, exist_ok=True)
            file_name = os.path.basename(file_path)
            dest_path = os.path.join(quarantine_dir, file_name)
            os.rename(file_path, dest_path)
            # Remove execute permissions
            os.chmod(dest_path, 0o600)
            logger.info(f"Quarantined file {file_path} to {dest_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to quarantine file {file_path}: {e}")
            return False

    def block_ip(self, ip_address: str):
        try:
            if platform.system().lower() == "windows":
                cmd = f'netsh advfirewall firewall add rule name="Block {ip_address}" dir=in action=block remoteip={ip_address}'
                subprocess.call(cmd, shell=True)
            else:
                cmd = f'iptables -A INPUT -s {ip_address} -j DROP'
                subprocess.call(cmd.split())
            logger.info(f"Blocked IP address {ip_address}")
            return True
        except Exception as e:
            logger.error(f"Failed to block IP {ip_address}: {e}")
            return False

    def isolate_endpoint(self):
        try:
            if platform.system().lower() == "windows":
                subprocess.call(['netsh', 'interface', 'set', 'interface', 'name="Wi-Fi"', 'admin=disabled'])
                subprocess.call(['netsh', 'interface', 'set', 'interface', 'name="Ethernet"', 'admin=disabled'])
            else:
                subprocess.call(['ip', 'link', 'set', 'down', 'dev', 'eth0'])
            logger.warning("Endpoint isolated from network.")
            return True
        except Exception as e:
            logger.error(f"Failed to isolate endpoint: {e}")
            return False

    def execute_response(self, action_plan: dict):
        results = {}
        if "terminate_pid" in action_plan:
            results["terminate"] = self.terminate_process(action_plan["terminate_pid"])
        if "quarantine_file" in action_plan:
            results["quarantine"] = self.quarantine_file(action_plan["quarantine_file"])
        if "block_ip" in action_plan:
            results["block_ip"] = self.block_ip(action_plan["block_ip"])
        if action_plan.get("isolate_endpoint"):
            results["isolate"] = self.isolate_endpoint()
        return results
