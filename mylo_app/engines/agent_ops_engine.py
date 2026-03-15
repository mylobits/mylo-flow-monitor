import json
import threading
import time
from collections import deque


class AgentOpsEngine:
    def __init__(self, *, state_file: str, socketio, logger):
        self.state_file = state_file
        self.socketio = socketio
        self.logger = logger
        self.lock = threading.Lock()
        self.findings = deque(maxlen=500)
        self.presence = {
            "connected": False,
            "agent_name": "",
            "agent_model": "",
            "session_id": "",
            "last_seen_unix": 0,
            "role": "",
        }
        self.ui_state = {
            "view_mode": "MAP",
            "last_action": "",
            "last_action_unix": 0,
        }
        self._load_state_file()

    def _load_state_file(self):
        try:
            with open(self.state_file, "r", encoding="utf-8-sig") as f:
                js = json.load(f)
            if not isinstance(js, dict):
                return
            with self.lock:
                if isinstance(js.get("presence"), dict):
                    self.presence.update(js["presence"])
                if isinstance(js.get("ui_state"), dict):
                    self.ui_state.update(js["ui_state"])
                if isinstance(js.get("findings"), list):
                    self.findings.clear()
                    for item in js["findings"][-500:]:
                        if isinstance(item, dict):
                            self.findings.append(item)
        except FileNotFoundError:
            return
        except Exception as exc:
            self.logger.warning("agent_state_load_failed file=%s error=%s", self.state_file, exc)

    def _save_state_file(self):
        try:
            with self.lock:
                payload = {
                    "presence": dict(self.presence),
                    "ui_state": dict(self.ui_state),
                    "findings": list(self.findings),
                }
            with open(self.state_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
        except Exception as exc:
            self.logger.warning("agent_state_save_failed file=%s error=%s", self.state_file, exc)

    def get_state(self) -> dict:
        with self.lock:
            return {
                "presence": dict(self.presence),
                "ui_state": dict(self.ui_state),
                "findings_count": len(self.findings),
                "state_file": self.state_file,
            }

    def set_presence(self, payload: dict, role: str = "") -> dict:
        now = int(time.time())
        with self.lock:
            self.presence["connected"] = bool(payload.get("connected", True))
            self.presence["agent_name"] = str(payload.get("agent_name") or self.presence.get("agent_name") or "")[:80]
            self.presence["agent_model"] = str(payload.get("agent_model") or self.presence.get("agent_model") or "")[:80]
            self.presence["session_id"] = str(payload.get("session_id") or self.presence.get("session_id") or "")[:120]
            self.presence["last_seen_unix"] = now
            self.presence["role"] = str(role or self.presence.get("role") or "")
            out = dict(self.presence)
        self._save_state_file()
        self.socketio.emit("agent_presence_update", out)
        return out

    def set_ui_action(self, action: dict) -> dict:
        now = int(time.time())
        with self.lock:
            view_mode = str(action.get("view_mode") or "").strip().upper()
            if view_mode in {"MAP", "DIAGRAM"}:
                self.ui_state["view_mode"] = view_mode
            self.ui_state["last_action"] = str(action.get("action") or "ui_action")[:80]
            self.ui_state["last_action_unix"] = now
            out = dict(self.ui_state)
        self._save_state_file()
        self.socketio.emit("agent_ui_action", {"ok": True, "ui_state": out, "action": action})
        return out

    def add_finding(self, finding: dict, author: str = "agent") -> dict:
        now = int(time.time())
        ip = str(finding.get("ip") or "").strip()
        severity = str(finding.get("severity") or "medium").strip().lower()
        if severity not in {"low", "medium", "high"}:
            severity = "medium"
        item = {
            "id": f"af-{int(time.time()*1000)}-{len(self.findings)}",
            "ts": now,
            "source": "agent",
            "author": str(author or "agent")[:80],
            "title": str(finding.get("title") or "Suspicious activity detected")[:200],
            "ip": ip,
            "zone": str(finding.get("zone") or "").upper()[:20],
            "severity": severity,
            "score": float(finding.get("score") or 0),
            "summary": str(finding.get("summary") or "")[:400],
            "reasons": [str(x)[:120] for x in (finding.get("reasons") if isinstance(finding.get("reasons"), list) else [])][:10],
            "recommended_action": str(finding.get("recommended_action") or "")[:120],
            "details": finding.get("details") if isinstance(finding.get("details"), dict) else {},
            "status": str(finding.get("status") or "open")[:24],
        }
        with self.lock:
            self.findings.appendleft(item)
        self._save_state_file()
        self.socketio.emit("agent_finding", item)
        return item

    def list_findings(self, limit: int = 50) -> list[dict]:
        try:
            lim = max(1, min(int(limit), 500))
        except (TypeError, ValueError):
            lim = 50
        with self.lock:
            return list(self.findings)[:lim]

    def clear_findings(self) -> int:
        with self.lock:
            n = len(self.findings)
            self.findings.clear()
        self._save_state_file()
        self.socketio.emit("agent_findings_cleared", {"ok": True, "cleared": n})
        return n
