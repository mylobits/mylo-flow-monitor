import ipaddress
import subprocess
import threading
import time
from collections import deque


class TracePathEngine:
    def __init__(self, *, app_settings_engine, logger):
        self.app_settings_engine = app_settings_engine
        self.logger = logger
        self.lock = threading.Lock()
        self.cv = threading.Condition()
        self.queue = deque(maxlen=500)
        self.pending = set()
        self.cache = {}
        self.stop_event = threading.Event()
        self.worker = None

    def start(self):
        if self.worker and self.worker.is_alive():
            return
        self.stop_event.clear()
        self.worker = threading.Thread(target=self._worker_loop, daemon=True, name="tracepath-worker")
        self.worker.start()

    def stop(self):
        self.stop_event.set()
        with self.cv:
            self.cv.notify_all()
        if self.worker:
            self.worker.join(timeout=2)
        self.worker = None

    def _parse_traceroute_output(self, output: str) -> list[str]:
        hops = []
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if not line[0].isdigit():
                continue
            tokens = line.replace("(", " ").replace(")", " ").split()
            hop_ip = None
            for token in tokens[1:]:
                try:
                    hop_ip = str(ipaddress.ip_address(token))
                    break
                except ValueError:
                    continue
            if hop_ip:
                hops.append(hop_ip)
        return hops

    def _run_traceroute(self, target_ip: str, max_hops: int, timeout_sec: int) -> list[str]:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", str(timeout_sec), target_ip]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(3, max_hops * timeout_sec + 2))
        if proc.returncode not in {0, 1}:
            return []
        return self._parse_traceroute_output(proc.stdout or "")

    def _worker_loop(self):
        while not self.stop_event.is_set():
            target = None
            with self.cv:
                if not self.queue:
                    self.cv.wait(timeout=0.5)
                if self.queue:
                    target = self.queue.popleft()
                    self.pending.discard(target)
            if not target:
                continue

            cfg = self.app_settings_engine.get_public().get("wan_path", {})
            if not cfg.get("trace_enabled", False):
                continue
            ttl = int(cfg.get("trace_cache_ttl_sec", 1800))
            max_hops = int(cfg.get("trace_max_hops", 6))
            timeout_sec = int(cfg.get("trace_timeout_sec", 1))

            now = int(time.time())
            hops = []
            err = ""
            try:
                hops = self._run_traceroute(target, max_hops=max_hops, timeout_sec=timeout_sec)
            except FileNotFoundError:
                err = "traceroute_not_found"
            except subprocess.TimeoutExpired:
                err = "traceroute_timeout"
            except Exception as exc:
                err = f"traceroute_error_{type(exc).__name__}"

            with self.lock:
                self.cache[target] = {
                    "hops": hops,
                    "error": err,
                    "updated_at": now,
                    "expires_at": now + (ttl if hops else min(300, ttl)),
                }

    def _enqueue(self, ip: str):
        with self.cv:
            if ip in self.pending:
                return
            self.pending.add(ip)
            self.queue.append(ip)
            self.cv.notify()

    def get_path(self, ip: str, refresh: bool = False) -> dict:
        try:
            target = str(ipaddress.ip_address(ip))
        except ValueError:
            return {"ok": False, "error": "invalid_ip", "ip": ip}

        if self.app_settings_engine.is_local_ip(target):
            return {"ok": False, "error": "local_ip_skipped", "ip": target}

        cfg = self.app_settings_engine.get_public().get("wan_path", {})
        if not cfg.get("trace_enabled", False):
            return {"ok": False, "error": "trace_disabled", "ip": target}

        now = int(time.time())
        with self.lock:
            item = self.cache.get(target)
        if item and (not refresh) and now < int(item.get("expires_at", 0)):
            return {
                "ok": True,
                "ip": target,
                "cached": True,
                "hops": list(item.get("hops") or []),
                "error": item.get("error") or "",
                "updated_at": item.get("updated_at"),
                "expires_at": item.get("expires_at"),
            }

        self._enqueue(target)
        if item:
            return {
                "ok": True,
                "ip": target,
                "cached": True,
                "stale": True,
                "hops": list(item.get("hops") or []),
                "error": item.get("error") or "",
                "updated_at": item.get("updated_at"),
                "expires_at": item.get("expires_at"),
            }
        return {"ok": False, "queued": True, "ip": target, "error": "trace_queued"}

    def enrich_flow_payload(self, payload: dict):
        cfg = self.app_settings_engine.get_public().get("wan_path", {})
        if not cfg.get("trace_enabled", False):
            return

        dst_ip = str(payload.get("dst_ip") or "").strip()
        src_ip = str(payload.get("src_ip") or "").strip()
        target = ""
        if dst_ip and not self.app_settings_engine.is_local_ip(dst_ip):
            target = dst_ip
        elif src_ip and not self.app_settings_engine.is_local_ip(src_ip):
            target = src_ip
        if not target:
            return

        info = self.get_path(target, refresh=False)
        hops = info.get("hops") if isinstance(info, dict) else None
        if isinstance(hops, list) and hops:
            payload["trace_hops"] = hops[: int(cfg.get("trace_max_hops", 6))]
