import json
import threading
import time
from collections import deque


class McpGatewayEngine:
    READ_TOOLS = {
        "get_alert_setup",
        "get_rule_health",
        "run_backtest",
        "get_webhook_config",
        "get_threat_intel_config",
        "lookup_ip_intel",
        "lookup_host_profile",
        "lookup_trace_path",
        "analyze_suspicious_ips",
        "validate_zone_integrity",
        "get_agent_state",
        "get_agent_findings",
        "get_app_settings",
        "get_alert_rules",
    }
    WRITE_TOOLS = {
        "update_alert_setup",
        "update_webhook_config",
        "test_webhook",
        "update_threat_intel_config",
        "update_app_settings",
        "update_alert_rules",
        "set_agent_presence",
        "set_ui_state",
        "publish_agent_finding",
        "clear_agent_findings",
    }

    def __init__(self, *, config_file: str, logger):
        self.config_file = config_file
        self.logger = logger
        self.lock = threading.Lock()
        self.audit = deque(maxlen=500)
        self.config = {
            "enabled": False,
            "tokens": [],
            "allow_write": False,
        }
        self._load_config()

    def _load_config(self):
        try:
            with open(self.config_file, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                self.update_config(cfg, persist=False)
        except FileNotFoundError:
            return
        except Exception as exc:
            self.logger.warning("mcp_config_load_failed file=%s error=%s", self.config_file, exc)

    def _sanitize_tokens(self, tokens) -> list[dict]:
        out = []
        if not isinstance(tokens, list):
            return out
        for item in tokens[:100]:
            if not isinstance(item, dict):
                continue
            token = str(item.get("token") or "").strip()
            if not token:
                continue
            role = str(item.get("role") or "reader").strip().lower()
            if role not in {"reader", "editor", "admin"}:
                role = "reader"
            out.append({"token": token, "role": role, "name": str(item.get("name") or role)[:64]})
        return out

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
            self.config["allow_write"] = _to_bool(cfg.get("allow_write"), self.config["allow_write"])
            if "tokens" in cfg:
                self.config["tokens"] = self._sanitize_tokens(cfg.get("tokens"))
            internal = dict(self.config)
        if persist:
            try:
                with open(self.config_file, "w", encoding="utf-8") as f:
                    json.dump(internal, f, indent=2)
            except Exception as exc:
                self.logger.warning("mcp_config_save_failed file=%s error=%s", self.config_file, exc)
        return self.get_public_config()

    def get_public_config(self) -> dict:
        with self.lock:
            tokens = self.config.get("tokens") or []
            return {
                "enabled": bool(self.config.get("enabled")),
                "allow_write": bool(self.config.get("allow_write")),
                "tokens_count": len(tokens),
                "token_names": [str(t.get("name") or "token") for t in tokens],
                "config_file": self.config_file,
            }

    def get_capabilities(self) -> dict:
        return {
            "name": "mylo-mcp-gateway-v1",
            "version": "1.0",
            "read_tools": sorted(self.READ_TOOLS),
            "write_tools": sorted(self.WRITE_TOOLS),
        }

    def _extract_token(self, req) -> str:
        auth = str(req.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return str(req.headers.get("X-MCP-Token") or "").strip()

    def authenticate(self, req) -> tuple[bool, str]:
        with self.lock:
            if not self.config.get("enabled", False):
                return False, "mcp_disabled"
            token = self._extract_token(req)
            if not token:
                return False, "missing_token"
            for t in self.config.get("tokens") or []:
                if token == str(t.get("token") or ""):
                    return True, str(t.get("role") or "reader")
            return False, "invalid_token"

    def can_invoke(self, role: str, tool: str) -> bool:
        if tool in self.READ_TOOLS:
            return role in {"reader", "editor", "admin"}
        if tool in self.WRITE_TOOLS:
            with self.lock:
                allow_write = bool(self.config.get("allow_write"))
            return allow_write and role in {"editor", "admin"}
        return False

    def add_audit(self, role: str, tool: str, ok: bool, args: dict | None = None, error: str | None = None):
        self.audit.appendleft(
            {
                "ts": int(time.time()),
                "role": role,
                "tool": tool,
                "ok": bool(ok),
                "error": error or "",
                "args_keys": sorted(list((args or {}).keys()))[:20],
            }
        )

    def get_audit(self, limit: int = 50) -> list[dict]:
        try:
            lim = max(1, min(int(limit), 500))
        except (TypeError, ValueError):
            lim = 50
        return list(self.audit)[:lim]
