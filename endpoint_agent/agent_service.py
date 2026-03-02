import win32serviceutil
import win32service
import win32event
import servicemanager
import threading
from agent import start_agent

class RansomwareAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "RansomwareAgent"
    _svc_display_name_ = "Behavioral Ransomware Detection Agent"
    _svc_description_ = "Monitors endpoint behavior and sends telemetry to backend."

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.stop_event = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_event.set()
        win32event.SetEvent(self.hWaitStop)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("Ransomware Agent Service Started")
        start_agent(self.stop_event)

if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(RansomwareAgentService)
