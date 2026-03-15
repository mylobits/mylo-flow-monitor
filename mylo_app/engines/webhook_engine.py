import json
import threading
import time
import urllib.error
import urllib.request
from collections import deque


class WebhookEngine:
    def __init__(self, *, config_file: str, logger):
        self.config_file = config_file
        self.logger = logger
        self.lock = threading.Lock()
        self.config = {
            "enabled": False,
            "url": "",
            "auth_header": "X-Webhook-Token",
            "auth_token": "",
            "timeout_sec": 3,
        }
        self.queue = deque(maxlen=1000)
        self.cv = threading.Condition()
        self.stop_event = threading.Event()
        self.worker = None
        self._load_config_file()

    def _load_config_file(self):
        try:
            with open(self.config_file, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                self.update_config(cfg, persist=False)
        except FileNotFoundError:
            return
        except Exception as exc:
            self.logger.warning("webhook_config_load_failed file=%s error=%s", self.config_file, exc)

    def start(self):
        if self.worker and self.worker.is_alive():
            return
        self.stop_event.clear()
        self.worker = threading.Thread(target=self._worker_loop, daemon=True, name="webhook-worker")
        self.worker.start()

    def stop(self):
        self.stop_event.set()
        with self.cv:
            self.cv.notify_all()
        if self.worker:
            self.worker.join(timeout=3)

    def get_public(self) -> dict:
        with self.lock:
            return {
                "enabled": bool(self.config.get("enabled", False)),
                "url": str(self.config.get("url") or ""),
                "auth_header": str(self.config.get("auth_header") or "X-Webhook-Token"),
                "has_auth_token": bool(self.config.get("auth_token")),
                "timeout_sec": int(self.config.get("timeout_sec") or 3),
                "config_file": self.config_file,
            }

    def _get_internal(self) -> dict:
        with self.lock:
            return dict(self.config)

    def update_config(self, cfg: dict, persist: bool = True) -> dict:
        def _to_bool(v, fallback):
            if isinstance(v, bool):
                return v
            if isinstance(v, str):
                return v.strip().lower() in {"1", "true", "yes", "on"}
            if isinstance(v, (int, float)):
                return bool(v)
            return fallback

        with self.lock:
            self.config["enabled"] = _to_bool(cfg.get("enabled"), self.config["enabled"])
            if "url" in cfg:
                self.config["url"] = str(cfg.get("url") or "").strip()
            if "auth_header" in cfg:
                self.config["auth_header"] = str(cfg.get("auth_header") or "X-Webhook-Token").strip()[:64]
            if "auth_token" in cfg:
                self.config["auth_token"] = str(cfg.get("auth_token") or "").strip()
            try:
                timeout_val = int(cfg.get("timeout_sec", self.config["timeout_sec"]))
            except (TypeError, ValueError):
                timeout_val = int(self.config["timeout_sec"])
            self.config["timeout_sec"] = max(1, min(15, timeout_val))
            internal = dict(self.config)

        if persist:
            try:
                with open(self.config_file, "w", encoding="utf-8") as f:
                    json.dump(internal, f, indent=2)
            except Exception as exc:
                self.logger.warning("webhook_config_save_failed file=%s error=%s", self.config_file, exc)
        return self.get_public()

    def enqueue_alert(self, alert: dict):
        if not isinstance(alert, dict):
            return
        cfg = self.get_public()
        if not cfg.get("enabled") or not cfg.get("url"):
            return
        with self.cv:
            self.queue.append({"event": "alert", "ts": int(time.time()), "payload": alert})
            self.cv.notify()

    def send_test(self, payload: dict | None = None) -> dict:
        body = {"event": "webhook_test", "ts": int(time.time()), "payload": payload or {"message": "test"}}
        return self._post(body)

    def _post(self, body: dict) -> dict:
        cfg = self._get_internal()
        url = str(cfg.get("url") or "").strip()
        if not url:
            return {"ok": False, "error": "missing_url"}
        headers = {"Content-Type": "application/json"}
        auth_token = str(cfg.get("auth_token") or "").strip()
        auth_header = str(cfg.get("auth_header") or "X-Webhook-Token").strip()
        if auth_token:
            headers[auth_header] = auth_token
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url=url, method="POST", headers=headers, data=data)
        timeout_sec = int(cfg.get("timeout_sec") or 3)
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                status = int(resp.status)
            return {"ok": 200 <= status < 300, "status": status}
        except urllib.error.HTTPError as exc:
            return {"ok": False, "status": int(exc.code), "error": f"http_{exc.code}"}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}"}

    def _worker_loop(self):
        while not self.stop_event.is_set():
            item = None
            with self.cv:
                if not self.queue:
                    self.cv.wait(timeout=0.5)
                if self.queue:
                    item = self.queue.popleft()
            if not item:
                continue
            result = self._post(item)
            if not result.get("ok"):
                self.logger.warning("webhook_send_failed result=%s", result)
