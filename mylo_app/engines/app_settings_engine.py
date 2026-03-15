import ipaddress
import json
import threading


def _parse_local_cidrs(cidr_values, logger) -> tuple[list[str], list[ipaddress._BaseNetwork]]:
    if isinstance(cidr_values, str):
        raw_items = [c.strip() for c in cidr_values.replace("\n", ",").split(",") if c.strip()]
    elif isinstance(cidr_values, list):
        raw_items = [str(c).strip() for c in cidr_values if str(c).strip()]
    else:
        raw_items = []

    cleaned = []
    networks = []
    for cidr in raw_items:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            cleaned.append(str(net))
            networks.append(net)
        except ValueError:
            logger.warning("invalid_cidr_ignored cidr=%s", cidr)
    return cleaned, networks


def _parse_gateway_hints(hints_value, logger) -> tuple[list[dict], list[dict]]:
    raw_items = []
    if isinstance(hints_value, dict):
        for cidr, gw in hints_value.items():
            raw_items.append({"cidr": str(cidr).strip(), "gateway": str(gw).strip()})
    elif isinstance(hints_value, list):
        for item in hints_value:
            if isinstance(item, dict):
                raw_items.append({"cidr": str(item.get("cidr") or "").strip(), "gateway": str(item.get("gateway") or "").strip()})
            elif isinstance(item, str):
                raw = item.strip()
                if not raw:
                    continue
                if "=" in raw:
                    cidr, gw = raw.split("=", 1)
                elif "," in raw:
                    cidr, gw = raw.split(",", 1)
                else:
                    continue
                raw_items.append({"cidr": cidr.strip(), "gateway": gw.strip()})
    elif isinstance(hints_value, str):
        for line in hints_value.replace(";", "\n").splitlines():
            raw = line.strip()
            if not raw:
                continue
            if "=" in raw:
                cidr, gw = raw.split("=", 1)
            elif "," in raw:
                cidr, gw = raw.split(",", 1)
            else:
                continue
            raw_items.append({"cidr": cidr.strip(), "gateway": gw.strip()})

    cleaned_public = []
    parsed = []
    seen = set()
    for item in raw_items:
        cidr = str(item.get("cidr") or "").strip()
        gw = str(item.get("gateway") or "").strip()
        if not cidr or not gw:
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            gw_ip = ipaddress.ip_address(gw)
            if gw_ip.version != net.version:
                continue
            key = (str(net), str(gw_ip))
            if key in seen:
                continue
            seen.add(key)
            cleaned_public.append({"cidr": str(net), "gateway": str(gw_ip)})
            parsed.append({"network": net, "gateway": str(gw_ip)})
        except ValueError:
            logger.warning("invalid_gateway_hint_ignored cidr=%s gateway=%s", cidr, gw)
    return cleaned_public, parsed


class AppSettingsEngine:
    def __init__(self, *, config_file: str, local_cidrs_raw: str, default_local_cidrs: str, default_host_profiler_ports: list[int], logger):
        self.config_file = config_file
        self.local_cidrs_raw = local_cidrs_raw
        self.default_local_cidrs = default_local_cidrs
        self.default_host_profiler_ports = list(default_host_profiler_ports)
        self.logger = logger
        self.lock = threading.Lock()
        self.local_cidrs, self.local_networks = _parse_local_cidrs(local_cidrs_raw, logger)
        self.gateway_hints_public = []
        self.gateway_hints = []
        self.host_profiler = {
            "enabled": False,
            "allow_local": True,
            "allow_external": False,
            "connect_timeout_ms": 120,
            "cache_ttl_sec": 1800,
            "ports": list(self.default_host_profiler_ports),
        }
        self.wan_path = {
            "enabled": True,
            "wan_ip": "",
            "wan_gateway_ip": "",
            "wan_label": "WAN",
            "wan_gateway_label": "WAN Gateway",
            "trace_enabled": False,
            "trace_cache_ttl_sec": 1800,
            "trace_max_hops": 6,
            "trace_timeout_sec": 1,
        }
        self.node_role_overrides = {}
        if not self.local_cidrs:
            self.local_cidrs, self.local_networks = _parse_local_cidrs(default_local_cidrs, logger)
        self._load_config_file()

    def _load_config_file(self):
        try:
            with open(self.config_file, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                self.update_settings(cfg, persist=False)
        except FileNotFoundError:
            return
        except Exception as exc:
            self.logger.warning("app_settings_load_failed file=%s error=%s", self.config_file, exc)

    def get_public(self) -> dict:
        with self.lock:
            return {
                "config_file": self.config_file,
                "local_cidrs": list(self.local_cidrs),
                "gateway_hints": list(self.gateway_hints_public),
                "host_profiler": dict(self.host_profiler),
                "wan_path": dict(self.wan_path),
                "node_role_overrides": dict(self.node_role_overrides),
            }

    def is_local_ip(self, ip: str) -> bool:
        try:
            ip_addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        with self.lock:
            return any(ip_addr in network for network in self.local_networks)

    def resolve_gateway_for_ip(self, ip: str) -> str | None:
        try:
            ip_addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        with self.lock:
            for hint in self.gateway_hints:
                if ip_addr in hint["network"]:
                    return str(hint["gateway"])
        return None

    def get_host_profiler_config(self) -> dict:
        with self.lock:
            return dict(self.host_profiler)

    def _sanitize_host_profiler(self, cfg: dict) -> dict:
        def _to_bool(v, fallback):
            if isinstance(v, bool):
                return v
            if isinstance(v, str):
                return v.strip().lower() in {"1", "true", "yes", "on"}
            if isinstance(v, (int, float)):
                return bool(v)
            return fallback

        def _to_int(v, fallback, mn, mx):
            try:
                n = int(v)
            except (TypeError, ValueError):
                n = fallback
            return max(mn, min(mx, n))

        ports_in = cfg.get("ports")
        ports = []
        if isinstance(ports_in, str):
            for p in ports_in.replace("\n", ",").split(","):
                p = p.strip()
                if not p:
                    continue
                try:
                    pn = int(p)
                    if 1 <= pn <= 65535:
                        ports.append(pn)
                except ValueError:
                    continue
        elif isinstance(ports_in, list):
            for p in ports_in:
                try:
                    pn = int(p)
                    if 1 <= pn <= 65535:
                        ports.append(pn)
                except (TypeError, ValueError):
                    continue

        if not ports:
            ports = list(self.host_profiler.get("ports", self.default_host_profiler_ports))
        ports = sorted(set(ports))[:20]

        return {
            "enabled": _to_bool(cfg.get("enabled"), self.host_profiler.get("enabled", False)),
            "allow_local": _to_bool(cfg.get("allow_local"), self.host_profiler.get("allow_local", True)),
            "allow_external": _to_bool(cfg.get("allow_external"), self.host_profiler.get("allow_external", False)),
            "connect_timeout_ms": _to_int(cfg.get("connect_timeout_ms"), self.host_profiler.get("connect_timeout_ms", 120), 40, 2000),
            "cache_ttl_sec": _to_int(cfg.get("cache_ttl_sec"), self.host_profiler.get("cache_ttl_sec", 1800), 30, 86400),
            "ports": ports,
        }

    def _sanitize_wan_path(self, cfg: dict) -> dict:
        def _to_bool(v, fallback):
            if isinstance(v, bool):
                return v
            if isinstance(v, str):
                return v.strip().lower() in {"1", "true", "yes", "on"}
            if isinstance(v, (int, float)):
                return bool(v)
            return fallback

        def _clean_ip(v) -> str:
            raw = str(v or "").strip()
            if not raw:
                return ""
            try:
                return str(ipaddress.ip_address(raw))
            except ValueError:
                return ""

        def _to_int(v, fallback, mn, mx):
            try:
                n = int(v)
            except (TypeError, ValueError):
                n = fallback
            return max(mn, min(mx, n))

        wan_ip = _clean_ip(cfg.get("wan_ip"))
        wan_gw_ip = _clean_ip(cfg.get("wan_gateway_ip"))

        return {
            "enabled": _to_bool(cfg.get("enabled"), self.wan_path.get("enabled", True)),
            "wan_ip": wan_ip,
            "wan_gateway_ip": wan_gw_ip,
            "wan_label": str(cfg.get("wan_label") or self.wan_path.get("wan_label") or "WAN")[:48],
            "wan_gateway_label": str(cfg.get("wan_gateway_label") or self.wan_path.get("wan_gateway_label") or "WAN Gateway")[:48],
            "trace_enabled": _to_bool(cfg.get("trace_enabled"), self.wan_path.get("trace_enabled", False)),
            "trace_cache_ttl_sec": _to_int(cfg.get("trace_cache_ttl_sec"), self.wan_path.get("trace_cache_ttl_sec", 1800), 60, 86400),
            "trace_max_hops": _to_int(cfg.get("trace_max_hops"), self.wan_path.get("trace_max_hops", 6), 2, 16),
            "trace_timeout_sec": _to_int(cfg.get("trace_timeout_sec"), self.wan_path.get("trace_timeout_sec", 1), 1, 4),
        }

    def _sanitize_node_role_overrides(self, cfg: dict) -> dict:
        if not isinstance(cfg, dict):
            return dict(self.node_role_overrides)
        allowed = {"source", "gateway", "service", "wan", "AUTO"}
        out = {}
        for k, v in list(cfg.items())[:2000]:
            ip = str(k or "").strip()
            role = str(v or "").strip()
            if not ip or role not in allowed:
                continue
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                continue
            if role != "AUTO":
                out[ip] = role
        return out

    def update_settings(self, cfg: dict, persist: bool = True) -> dict:
        cidrs = cfg.get("local_cidrs")
        if isinstance(cidrs, str):
            cidr_list = [c.strip() for c in cidrs.replace("\n", ",").split(",") if c.strip()]
        elif isinstance(cidrs, list):
            cidr_list = [str(c).strip() for c in cidrs if str(c).strip()]
        else:
            cidr_list = self.local_cidrs

        clean_cidrs, clean_networks = _parse_local_cidrs(cidr_list, self.logger)
        if not clean_cidrs:
            clean_cidrs, clean_networks = _parse_local_cidrs(self.default_local_cidrs, self.logger)

        if "gateway_hints" in cfg:
            clean_gateway_hints_public, clean_gateway_hints = _parse_gateway_hints(cfg.get("gateway_hints"), self.logger)
        else:
            clean_gateway_hints_public = list(self.gateway_hints_public)
            clean_gateway_hints = list(self.gateway_hints)

        host_profiler_cfg = cfg.get("host_profiler") if isinstance(cfg.get("host_profiler"), dict) else dict(self.host_profiler)
        wan_path_cfg = cfg.get("wan_path") if isinstance(cfg.get("wan_path"), dict) else dict(self.wan_path)
        node_role_overrides_cfg = cfg.get("node_role_overrides") if isinstance(cfg.get("node_role_overrides"), dict) else dict(self.node_role_overrides)

        with self.lock:
            self.local_cidrs = clean_cidrs
            self.local_networks = clean_networks
            self.gateway_hints_public = clean_gateway_hints_public
            self.gateway_hints = clean_gateway_hints
            self.host_profiler = self._sanitize_host_profiler(host_profiler_cfg)
            self.wan_path = self._sanitize_wan_path(wan_path_cfg)
            self.node_role_overrides = self._sanitize_node_role_overrides(node_role_overrides_cfg)
            out_cfg = {
                "local_cidrs": list(self.local_cidrs),
                "gateway_hints": list(self.gateway_hints_public),
                "host_profiler": dict(self.host_profiler),
                "wan_path": dict(self.wan_path),
                "node_role_overrides": dict(self.node_role_overrides),
            }

        if persist:
            try:
                with open(self.config_file, "w", encoding="utf-8") as f:
                    json.dump(out_cfg, f, indent=2)
            except Exception as exc:
                self.logger.warning("app_settings_save_failed file=%s error=%s", self.config_file, exc)

        return self.get_public()
