import ipaddress
import json
import threading
import time
import urllib.error
import urllib.request


class ThreatIntelEngine:
    def __init__(self, *, config_file: str, app_settings_engine, logger):
        self.config_file = config_file
        self.app_settings_engine = app_settings_engine
        self.logger = logger
        self.lock = threading.Lock()
        self.cache: dict[str, dict] = {}
        self.config = {
            "enabled": True,
            "provider_shodan": True,
            "provider_abuseipdb": False,
            "provider_otx": False,
            "cache_ttl_sec": 3600,
            "http_timeout_sec": 3,
            "abuseipdb_api_key": "",
            "otx_api_key": "",
        }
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
            self.logger.warning("threat_intel_config_load_failed file=%s error=%s", self.config_file, exc)

    def get_config_public(self) -> dict:
        with self.lock:
            return {
                "enabled": bool(self.config.get("enabled", True)),
                "provider_shodan": bool(self.config.get("provider_shodan", True)),
                "provider_abuseipdb": bool(self.config.get("provider_abuseipdb", False)),
                "provider_otx": bool(self.config.get("provider_otx", False)),
                "cache_ttl_sec": int(self.config.get("cache_ttl_sec", 3600)),
                "http_timeout_sec": int(self.config.get("http_timeout_sec", 3)),
                "has_abuseipdb_key": bool(self.config.get("abuseipdb_api_key")),
                "has_otx_key": bool(self.config.get("otx_api_key")),
                "config_file": self.config_file,
            }

    def _get_internal_config(self) -> dict:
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

        def _to_int(v, fallback, min_v, max_v):
            try:
                n = int(v)
            except (TypeError, ValueError):
                n = fallback
            return max(min_v, min(max_v, n))

        with self.lock:
            self.config["enabled"] = _to_bool(cfg.get("enabled"), self.config["enabled"])
            self.config["provider_shodan"] = _to_bool(cfg.get("provider_shodan"), self.config["provider_shodan"])
            self.config["provider_abuseipdb"] = _to_bool(cfg.get("provider_abuseipdb"), self.config["provider_abuseipdb"])
            self.config["provider_otx"] = _to_bool(cfg.get("provider_otx"), self.config["provider_otx"])
            self.config["cache_ttl_sec"] = _to_int(cfg.get("cache_ttl_sec"), self.config["cache_ttl_sec"], 30, 86400)
            self.config["http_timeout_sec"] = _to_int(cfg.get("http_timeout_sec"), self.config["http_timeout_sec"], 1, 15)
            if "abuseipdb_api_key" in cfg:
                self.config["abuseipdb_api_key"] = str(cfg.get("abuseipdb_api_key") or "").strip()
            if "otx_api_key" in cfg:
                self.config["otx_api_key"] = str(cfg.get("otx_api_key") or "").strip()
            internal_cfg = dict(self.config)

        if persist:
            try:
                with open(self.config_file, "w", encoding="utf-8") as f:
                    json.dump(internal_cfg, f, indent=2)
            except Exception as exc:
                self.logger.warning("threat_intel_config_save_failed file=%s error=%s", self.config_file, exc)

        return self.get_config_public()

    def _fetch_shodan_internetdb(self, ip: str, timeout_sec: int) -> dict:
        url = f"https://internetdb.shodan.io/{ip}"
        req = urllib.request.Request(url=url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            js = json.loads(body)

        open_ports = js.get("ports") if isinstance(js.get("ports"), list) else []
        vulns = js.get("vulns") if isinstance(js.get("vulns"), list) else []
        hostnames = js.get("hostnames") if isinstance(js.get("hostnames"), list) else []
        tags = js.get("tags") if isinstance(js.get("tags"), list) else []

        risk = "low"
        score = 10
        if vulns:
            risk = "high"
            score = 80
        elif len(open_ports) >= 4:
            risk = "medium"
            score = 45
        elif len(open_ports) >= 1:
            risk = "low"
            score = 20

        return {
            "provider": "shodan_internetdb",
            "ip": ip,
            "open_ports": open_ports,
            "vulns": vulns,
            "hostnames": hostnames,
            "tags": tags,
            "risk_level": risk,
            "risk_score": score,
            "summary": f"ports={len(open_ports)} vulns={len(vulns)} hostnames={len(hostnames)}",
        }

    def _request_json(self, url: str, timeout_sec: int, headers: dict | None = None) -> dict:
        req = urllib.request.Request(url=url, method="GET", headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body)

    def _fetch_abuseipdb(self, ip: str, timeout_sec: int, api_key: str) -> dict:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        js = self._request_json(url, timeout_sec=timeout_sec, headers={"Key": api_key, "Accept": "application/json"})
        data = js.get("data") if isinstance(js, dict) else {}
        if not isinstance(data, dict):
            data = {}

        score = int(data.get("abuseConfidenceScore") or 0)
        total_reports = int(data.get("totalReports") or 0)
        country = data.get("countryCode") or "??"
        isp = data.get("isp") or ""

        if score >= 75:
            risk = "high"
        elif score >= 35:
            risk = "medium"
        else:
            risk = "low"

        return {
            "provider": "abuseipdb",
            "ip": ip,
            "abuse_confidence_score": score,
            "total_reports": total_reports,
            "country": country,
            "isp": isp,
            "usage_type": data.get("usageType"),
            "domain": data.get("domain"),
            "risk_level": risk,
            "risk_score": score,
            "summary": f"abuse_score={score} reports={total_reports} country={country}",
        }

    def _fetch_otx(self, ip: str, timeout_sec: int, api_key: str) -> dict:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        headers = {"X-OTX-API-KEY": api_key} if api_key else {}
        js = self._request_json(url, timeout_sec=timeout_sec, headers=headers)
        pulse_info = js.get("pulse_info") if isinstance(js, dict) else {}
        pulses = pulse_info.get("count") if isinstance(pulse_info, dict) else 0
        pulses = int(pulses or 0)

        score = min(100, pulses * 8)
        if score >= 70:
            risk = "high"
        elif score >= 30:
            risk = "medium"
        else:
            risk = "low"

        return {
            "provider": "alienvault_otx",
            "ip": ip,
            "pulse_count": pulses,
            "reputation": js.get("reputation"),
            "risk_level": risk,
            "risk_score": score,
            "summary": f"pulses={pulses}",
        }

    def _recommendation_from_score(self, score: int) -> str:
        if score >= 75:
            return "investigate_now"
        if score >= 40:
            return "watch_and_correlate"
        if score > 0:
            return "low_risk_monitor"
        return "no_external_signal"

    def lookup_ip(self, ip: str, force_refresh: bool = False) -> dict:
        try:
            parsed_ip = ipaddress.ip_address(ip)
        except ValueError:
            return {"ok": False, "error": "invalid_ip", "ip": ip}

        cfg_public = self.get_config_public()
        cfg_internal = self._get_internal_config()
        if not cfg_public.get("enabled", True):
            return {"ok": False, "error": "threat_intel_disabled", "ip": ip}

        cache_key = str(parsed_ip)
        if self.app_settings_engine.is_local_ip(cache_key):
            return {"ok": False, "error": "local_ip_skipped", "ip": cache_key, "local": True}

        now = int(time.time())
        ttl = int(cfg_public.get("cache_ttl_sec", 3600))

        with self.lock:
            if not force_refresh and cache_key in self.cache:
                cached = self.cache[cache_key]
                if now < int(cached.get("expires_at", 0)):
                    return {
                        "ok": bool(cached.get("ok")),
                        "cached": True,
                        "cached_until": cached.get("expires_at"),
                        "ip": cache_key,
                        "providers": cached.get("providers", []),
                        "best_risk_level": cached.get("best_risk_level", "unknown"),
                        "best_risk_score": cached.get("best_risk_score", 0),
                        "recommendation": cached.get("recommendation", "no_external_signal"),
                        "errors": cached.get("errors", []),
                        "source": "cache",
                    }

        providers = []
        errors = []
        timeout_sec = int(cfg_public.get("http_timeout_sec", 3))

        if cfg_public.get("provider_shodan", True):
            try:
                providers.append(self._fetch_shodan_internetdb(cache_key, timeout_sec=timeout_sec))
            except urllib.error.HTTPError as exc:
                errors.append(f"shodan_http_{exc.code}")
            except Exception as exc:
                errors.append(f"shodan_error_{type(exc).__name__}")

        if cfg_public.get("provider_abuseipdb", False):
            abuse_key = str(cfg_internal.get("abuseipdb_api_key") or "").strip()
            if not abuse_key:
                errors.append("abuseipdb_missing_api_key")
            else:
                try:
                    providers.append(self._fetch_abuseipdb(cache_key, timeout_sec=timeout_sec, api_key=abuse_key))
                except urllib.error.HTTPError as exc:
                    errors.append(f"abuseipdb_http_{exc.code}")
                except Exception as exc:
                    errors.append(f"abuseipdb_error_{type(exc).__name__}")

        if cfg_public.get("provider_otx", False):
            otx_key = str(cfg_internal.get("otx_api_key") or "").strip()
            if not otx_key:
                errors.append("otx_missing_api_key")
            else:
                try:
                    providers.append(self._fetch_otx(cache_key, timeout_sec=timeout_sec, api_key=otx_key))
                except urllib.error.HTTPError as exc:
                    errors.append(f"otx_http_{exc.code}")
                except Exception as exc:
                    errors.append(f"otx_error_{type(exc).__name__}")

        best_score = 0
        best_level = "unknown"
        for provider in providers:
            score = int(provider.get("risk_score") or 0)
            if score > best_score:
                best_score = score
                best_level = provider.get("risk_level") or "unknown"

        recommendation = self._recommendation_from_score(best_score)
        ok = bool(providers)
        if not providers and not errors:
            errors.append("no_provider_enabled")

        out = {
            "ok": ok,
            "cached": False,
            "cached_until": now + ttl,
            "ip": cache_key,
            "providers": providers,
            "best_risk_level": best_level,
            "best_risk_score": best_score,
            "recommendation": recommendation,
            "source": "live",
            "errors": errors,
        }

        with self.lock:
            fail_ttl = min(300, ttl)
            self.cache[cache_key] = {
                "expires_at": now + (ttl if ok else fail_ttl),
                "ok": ok,
                "providers": providers,
                "best_risk_level": best_level,
                "best_risk_score": best_score,
                "recommendation": recommendation,
                "errors": errors,
            }

        return out
