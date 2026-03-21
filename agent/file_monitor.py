import threading
import numpy as np
from watchdog.events import FileSystemEventHandler

file_modifications = 0
files_lock = threading.Lock()
recent_files = []
extension_changes = 0

class FileMonitor(FileSystemEventHandler):
    def on_created(self, event):
        self._record_event(event)
        
    def on_modified(self, event):
        self._record_event(event)
        
    def on_deleted(self, event):
        self._record_event(event)
        
    def on_moved(self, event):
        global extension_changes
        # Detect extension changes (common in ransomware)
        if not event.is_directory:
            src_ext = event.src_path.split('.')[-1] if '.' in event.src_path else ''
            dest_ext = event.dest_path.split('.')[-1] if '.' in event.dest_path else ''
            if src_ext != dest_ext:
                with files_lock:
                    extension_changes += 1
            self._record_event(event)

    def _record_event(self, event):
        global file_modifications, recent_files
        if event.is_directory:
            return
        with files_lock:
            file_modifications += 1
            path = getattr(event, 'dest_path', getattr(event, 'src_path', ''))
            if path:
                recent_files.append(path)
                if len(recent_files) > 10:
                    recent_files = recent_files[-10:]

def calculate_entropy(file_path):
    try:
        with open(file_path, "rb") as f:
            data = f.read(1024 * 64)
            if not data:
                return 0.0
            counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
            probs = counts[counts > 0] / float(len(data))
            return float(-np.sum(probs * np.log2(probs)))
    except Exception:
        return 0.0

def get_file_stats():
    global file_modifications, recent_files, extension_changes
    with files_lock:
        mod_rate = file_modifications
        ext_changes = extension_changes
        candidates = list(recent_files)
        file_modifications = 0
        extension_changes = 0
        recent_files = []
    return mod_rate, ext_changes, candidates
