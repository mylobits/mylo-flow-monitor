import ipaddress
import socket
import threading
import time


class HostProfilerEngine:
    def __init__(self, *, app_settings_engine, logger, default_ports):
        self.app_settings_engine = app_settings_engine
        self.logger = logger
        self.default_ports = list(default_ports)
        self.lock = threading.Lock()
        self.cache = {}

    def _probe_port(self, ip: str, port: int, timeout_sec: float) -> bool:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout_sec)
            return sock.connect_ex((ip, int(port))) == 0
        except OSError:
            return False
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _classify(open_ports: list[int], is_local: bool, gateway_hint_match: bool) -> str:
        ports = set(int(p) for p in open_ports)
        if gateway_hint_match:
            return "gateway"
        if 53 in ports:
            return "dns_server"
        if 179 in ports:
            return "router_bgp"
        if 161 in ports:
            return "network_device"
        if 445 in ports or 3389 in ports:
            return "windows_host"
        if 22 in ports and 80 not in ports and 443 not in ports:
            return "linux_host"
        if 80 in ports or 443 in ports or 8080 in ports:
            return "web_service"
        if is_local and ports:
            return "internal_host"
        if ports:
            return "exposed_host"
        return "unknown"

    def profile_ip(self, ip: str, force_refresh: bool = False) -> dict:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return {"ok": False, "error": "invalid_ip", "ip": ip}

        ip_s = str(parsed)
        cfg = self.app_settings_engine.get_host_profiler_config()
        if not cfg.get("enabled", False):
            return {"ok": False, "error": "host_profiler_disabled", "ip": ip_s}

        is_local = self.app_settings_engine.is_local_ip(ip_s)
        if is_local and not cfg.get("allow_local", True):
            return {"ok": False, "error": "local_ip_skipped", "ip": ip_s, "local": True}
        if (not is_local) and not cfg.get("allow_external", False):
            return {"ok": False, "error": "external_ip_skipped", "ip": ip_s, "local": False}

        now = int(time.time())
        ttl = int(cfg.get("cache_ttl_sec", 1800))

        with self.lock:
            cached = self.cache.get(ip_s)
            if cached and not force_refresh and now < int(cached.get("expires_at", 0)):
                return {"ok": True, "cached": True, "source": "cache", **cached["result"]}

        timeout_sec = max(0.04, min(2.0, int(cfg.get("connect_timeout_ms", 120)) / 1000.0))
        ports = [int(p) for p in (cfg.get("ports") or self.default_ports)]
        ports = [p for p in ports if 1 <= p <= 65535][:20]

        open_ports = []
        started = time.perf_counter()
        for port in ports:
            if self._probe_port(ip_s, port, timeout_sec):
                open_ports.append(port)
        elapsed_ms = int((time.perf_counter() - started) * 1000)

        hinted_gateway = self.app_settings_engine.resolve_gateway_for_ip(ip_s) == ip_s
        node_type = self._classify(open_ports, is_local=is_local, gateway_hint_match=hinted_gateway)
        result = {
            "ip": ip_s,
            "local": bool(is_local),
            "open_ports": open_ports,
            "scanned_ports": ports,
            "node_type": node_type,
            "gateway_hint_match": bool(hinted_gateway),
            "scan_elapsed_ms": elapsed_ms,
            "cache_ttl_sec": ttl,
            "timestamp_unix": now,
        }

        with self.lock:
            self.cache[ip_s] = {"expires_at": now + ttl, "result": result}

        return {"ok": True, "cached": False, "source": "live", **result}
