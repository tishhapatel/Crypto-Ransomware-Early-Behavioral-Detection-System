import time
import threading
from datetime import datetime
from collections import defaultdict, deque, Counter
from typing import Dict
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileMovedEvent
from app.database import SessionLocal
from app.models import Event, RawEvent
import os
import math
import json
import psutil

class _Handler(FileSystemEventHandler):
    def __init__(self, counters, path_history, rename_pairs):
        super().__init__()
        self.counters = counters
        self.path_history = path_history
        self.rename_pairs = rename_pairs
    def on_created(self, event):
        self._record("create", event)
    def on_modified(self, event):
        self._record("modify", event)
    def on_moved(self, event: FileMovedEvent):
        self._record("rename", event)
    def on_deleted(self, event):
        self._record("delete", event)
    def _record(self, ev, event):
        now = time.time()
        self.counters[ev] += 1
        if not event.is_directory:
            src = getattr(event, "src_path", None)
            dst = getattr(event, "dest_path", None)
            self.path_history.append((now, ev, src, dst))
            if ev == "rename" and src and dst:
                self.rename_pairs.append((now, src, dst))
        db = SessionLocal()
        try:
            payload = {"event": ev, "src": getattr(event, "src_path", None), "dst": getattr(event, "dest_path", None)}
            db.add(RawEvent(payload=json.dumps(payload), timestamp=datetime.utcnow()))
            db.commit()
        finally:
            db.close()

class BehaviorMonitor:
    def __init__(self, root_path: str, on_snapshot=None):
        self.root_path = root_path
        self.observer = Observer()
        self.counters = defaultdict(int)
        self.path_history = deque(maxlen=5000)
        self.rename_pairs = deque(maxlen=2000)
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.proc_thread = threading.Thread(target=self._proc_loop, daemon=True)
        self.ext_switch_count = 0
        self.ext_switch_total = 0
        self.entropy_cache = {}
        self.entropy_delta_window = deque(maxlen=1000)
        self.size_variation_window = deque(maxlen=1000)
        self.high_entropy_writes = 0
        self.total_writes = 0
        self.proc_spawn_rate = 0.0
        self.child_process_count = 0
        self.on_snapshot = on_snapshot
    def start(self):
        handler = _Handler(self.counters, self.path_history, self.rename_pairs)
        self.observer.schedule(handler, self.root_path, recursive=True)
        self.observer.start()
        self.thread.start()
        self.proc_thread.start()
    def stop(self):
        self._stop.set()
        try:
            self.observer.stop()
            self.observer.join(timeout=2)
        except Exception:
            pass
    def _proc_loop(self):
        last_pids = set()
        while not self._stop.is_set():
            time.sleep(1)
            try:
                current = set(p.pid for p in psutil.process_iter(attrs=[]))
            except Exception:
                current = set()
            spawned = len(current - last_pids)
            self.proc_spawn_rate = spawned
            try:
                c_count = 0
                for p in psutil.process_iter(attrs=["pid"]):
                    try:
                        c_count += len(p.children())
                    except Exception:
                        pass
                self.child_process_count = c_count
            except Exception:
                self.child_process_count = 0
            last_pids = current
    def _file_entropy(self, path: str) -> float:
        try:
            if not os.path.isfile(path):
                return 0.0
            with open(path, "rb") as f:
                data = f.read(65536)
            if not data:
                return 0.0
            counts = Counter(data)
            n = float(len(data))
            ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
            return float(ent)
        except Exception:
            return 0.0
    def _ext(self, path: str | None) -> str:
        if not path:
            return ""
        return os.path.splitext(path)[1].lower()
    def _loop(self):
        last = time.time()
        while not self._stop.is_set():
            time.sleep(1)
            now = time.time()
            interval = now - last
            if interval <= 0:
                continue
            files_modified_per_second = self.counters["modify"] / interval
            rename_rate = self.counters["rename"] / interval
            file_delete_rate = self.counters["delete"] / interval
            new_file_creation_rate = self.counters["create"] / interval
            dirs = set()
            ext_counter = Counter()
            depths = []
            write_counts_per_sec = []
            recent = list(self.path_history)[-500:]
            per_sec = defaultdict(int)
            suspicious_exts = {".locky", ".encrypted", ".wnry", ".krab", ".cry", ".paycrypt", ".cerber", ".thor", ".zepto", ".crypt"}
            susp_ext_hits = 0
            ransom_note_flag = False
            for t, ev, src, dst in recent:
                p = dst if ev == "rename" and dst else src
                if not p:
                    continue
                parts = p.replace("\\", "/").split("/")
                if len(parts) > 1:
                    dirs.add("/".join(parts[:-1]))
                depths.append(len(parts))
                e = self._ext(p)
                if e:
                    ext_counter[e] += 1
                    if e in suspicious_exts:
                        susp_ext_hits += 1
                if ev in ("modify", "create"):
                    sec = int(t)
                    per_sec[sec] += 1
                name = os.path.basename(p).lower()
                if any(k in name for k in ["readme", "decrypt", "how_to", "recover", "ransom"]):
                    ransom_note_flag = True
                if ev == "modify":
                    ent = self._file_entropy(p)
                    prev = self.entropy_cache.get(p)
                    if prev is not None:
                        delta = abs(ent - prev)
                        self.entropy_delta_window.append(delta)
                        if ent > 7.0:
                            self.high_entropy_writes += 1
                    self.entropy_cache[p] = ent
                    self.total_writes += 1
                    try:
                        sz = os.path.getsize(p)
                        self.size_variation_window.append(sz)
                    except Exception:
                        pass
            write_counts_per_sec = list(per_sec.values())
            if write_counts_per_sec:
                mean_wc = sum(write_counts_per_sec) / len(write_counts_per_sec)
                var_wc = sum((x - mean_wc) ** 2 for x in write_counts_per_sec) / max(1, len(write_counts_per_sec))
            else:
                var_wc = 0.0
            directory_spread_rate = len(dirs) / max(1, interval)
            if ext_counter:
                total_ext = sum(ext_counter.values())
                ext_entropy = 0.0
                for c in ext_counter.values():
                    p = c / total_ext
                    ext_entropy -= p * math.log2(p)
                ext_diversity = len(ext_counter) / max(1, total_ext)
            else:
                ext_entropy = 0.0
                ext_diversity = 0.0
            max_depth = max(depths) if depths else 0
            avg_entropy_delta = sum(self.entropy_delta_window) / max(1, len(self.entropy_delta_window))
            max_entropy_delta = max(self.entropy_delta_window) if self.entropy_delta_window else 0.0
            if self.total_writes > 0:
                high_entropy_ratio = self.high_entropy_writes / self.total_writes
            else:
                high_entropy_ratio = 0.0
            unique_extension_count = len(ext_counter)
            suspicious_extension_ratio = susp_ext_hits / max(1, sum(ext_counter.values()))
            ext_switches = 0
            for _, s, d in list(self.rename_pairs)[-500:]:
                if self._ext(s) != self._ext(d):
                    ext_switches += 1
            self.ext_switch_total += len(self.rename_pairs)
            self.ext_switch_count += ext_switches
            rapid_extension_switch_flag = ext_switches > 5
            if self.size_variation_window:
                sz_mean = sum(self.size_variation_window) / len(self.size_variation_window)
                sz_var = sum((x - sz_mean) ** 2 for x in self.size_variation_window) / max(1, len(self.size_variation_window))
            else:
                sz_var = 0.0
            details = {
                "files_modified_per_second": float(files_modified_per_second),
                "file_write_burst_variance": float(var_wc),
                "rename_rate": float(rename_rate),
                "extension_entropy": float(ext_entropy),
                "extension_diversity_score": float(ext_diversity),
                "average_entropy_delta": float(avg_entropy_delta),
                "max_entropy_delta": float(max_entropy_delta),
                "directory_spread_rate": float(directory_spread_rate),
                "recursive_directory_depth": int(max_depth),
                "file_size_variation_rate": float(sz_var),
                "process_spawn_rate": float(self.proc_spawn_rate),
                "child_process_count": int(self.child_process_count),
                "registry_modification_rate": 0.0,
                "shadow_copy_deletion_flag": 0,
                "crypto_api_call_count": 0,
                "high_entropy_write_ratio": float(high_entropy_ratio),
                "file_delete_rate": float(file_delete_rate),
                "new_file_creation_rate": float(new_file_creation_rate),
                "unique_extension_count": int(unique_extension_count),
                "rapid_extension_switch_flag": bool(rapid_extension_switch_flag),
                "suspicious_extension_ratio": float(suspicious_extension_ratio),
                "ransom_note_pattern_flag": bool(ransom_note_flag),
            }
            if callable(self.on_snapshot):
                try:
                    self.on_snapshot(details)
                except Exception:
                    pass
            db = SessionLocal()
            try:
                db.add(Event(pid=0, process_name="fs_monitor", event_type="snapshot", details=json.dumps(details), timestamp=datetime.utcnow()))
                db.commit()
            finally:
                db.close()
            for k in list(self.counters.keys()):
                self.counters[k] = 0
            last = now
