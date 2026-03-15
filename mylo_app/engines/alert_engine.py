import json
import os
import time
from collections import defaultdict, deque

class AlertEngine:
    def __init__(
        self,
        *,
        window_sec: int,
        scan_min_unique_ports: int,
        scan_min_unique_dsts: int,
        exfil_min_bytes: int,
        cooldown_sec: int,
        rules_file: str,
        setup_file: str,
        rules_reload_sec: int,
        logger,
    ):
        self.window_sec = int(window_sec)
        self.min_unique_ports = int(scan_min_unique_ports)
        self.min_unique_dsts = int(scan_min_unique_dsts)
        self.exfil_min_bytes = int(exfil_min_bytes)
        self.cooldown_sec = int(cooldown_sec)
        self.by_src = defaultdict(deque)
        self.last_alert_ts = {}
        self.rules_file = rules_file
        self.setup_file = setup_file
        self._rules_mtime = None
        self._setup_mtime = None
        self._last_rules_reload_ts = 0
        self._last_setup_reload_ts = 0
        self.rules_reload_sec = int(rules_reload_sec)
        self.logger = logger
        self.quick = self._default_quick_setup()
        self.advanced_rules = []

        rules_env = os.getenv("MYLO_ALERT_RULES_JSON")
        if rules_env:
            self._apply_rules_json(rules_env, source="env")
        self.load_rules_file(force=True)
        self.load_setup_file(force=True)

    def _default_quick_setup(self) -> dict:
        return {
            "scan": {
                "enabled": True,
                "window_sec": self.window_sec,
                "min_unique_ports": self.min_unique_ports,
                "min_unique_dsts": self.min_unique_dsts,
                "cooldown_sec": self.cooldown_sec,
                "severity": "medium",
            },
            "exfil": {
                "enabled": True,
                "window_sec": self.window_sec,
                "min_bytes": self.exfil_min_bytes,
                "cooldown_sec": self.cooldown_sec,
                "severity": "high",
            },
            "cyber_threat": {
                "enabled": True,
                "window_sec": self.window_sec,
                "min_unique_dsts": max(10, self.min_unique_dsts),
                "min_bytes": max(5_000_000, self.exfil_min_bytes // 5),
                "require_scan_and_exfil": True,
                "cooldown_sec": max(self.cooldown_sec, 180),
                "severity": "high",
            },
        }

    def _apply_rules_dict(self, cfg: dict, source: str):
        self.window_sec = int(cfg.get("window_sec", self.window_sec))
        self.min_unique_ports = int(cfg.get("scan_min_unique_ports", self.min_unique_ports))
        self.min_unique_dsts = int(cfg.get("scan_min_unique_dsts", self.min_unique_dsts))
        self.exfil_min_bytes = int(cfg.get("exfil_min_bytes", self.exfil_min_bytes))
        self.cooldown_sec = int(cfg.get("cooldown_sec", self.cooldown_sec))
        self.logger.info(
            "alert_rules_loaded source=%s window=%s scan_ports=%s scan_dsts=%s exfil_bytes=%s cooldown=%s",
            source,
            self.window_sec,
            self.min_unique_ports,
            self.min_unique_dsts,
            self.exfil_min_bytes,
            self.cooldown_sec,
        )

    def as_dict(self) -> dict:
        return {
            "rules_file": self.rules_file,
            "window_sec": self.window_sec,
            "scan_min_unique_ports": self.min_unique_ports,
            "scan_min_unique_dsts": self.min_unique_dsts,
            "exfil_min_bytes": self.exfil_min_bytes,
            "cooldown_sec": self.cooldown_sec,
        }

    def get_setup_public(self) -> dict:
        return {
            "setup_file": self.setup_file,
            "quick": self.quick,
            "advanced_rules": self.advanced_rules,
        }

    def _safe_int(self, v, fallback: int, min_v: int, max_v: int) -> int:
        try:
            n = int(v)
        except (TypeError, ValueError):
            n = fallback
        return max(min_v, min(max_v, n))

    def _safe_bool(self, v, fallback: bool) -> bool:
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"1", "true", "yes", "on"}
        if isinstance(v, (int, float)):
            return bool(v)
        return fallback

    def _sanitize_setup(self, cfg: dict) -> dict:
        quick_src = cfg.get("quick") if isinstance(cfg.get("quick"), dict) else {}
        qd = self._default_quick_setup()

        def _sev(v, fallback):
            s = str(v or fallback).strip().lower()
            return s if s in {"low", "medium", "high"} else fallback

        scan_src = quick_src.get("scan") if isinstance(quick_src.get("scan"), dict) else {}
        exfil_src = quick_src.get("exfil") if isinstance(quick_src.get("exfil"), dict) else {}
        cyber_src = quick_src.get("cyber_threat") if isinstance(quick_src.get("cyber_threat"), dict) else {}

        quick = {
            "scan": {
                "enabled": self._safe_bool(scan_src.get("enabled"), qd["scan"]["enabled"]),
                "window_sec": self._safe_int(scan_src.get("window_sec"), qd["scan"]["window_sec"], 10, 86400),
                "min_unique_ports": self._safe_int(
                    scan_src.get("min_unique_ports"), qd["scan"]["min_unique_ports"], 1, 50000
                ),
                "min_unique_dsts": self._safe_int(scan_src.get("min_unique_dsts"), qd["scan"]["min_unique_dsts"], 1, 100000),
                "cooldown_sec": self._safe_int(scan_src.get("cooldown_sec"), qd["scan"]["cooldown_sec"], 1, 86400),
                "severity": _sev(scan_src.get("severity"), qd["scan"]["severity"]),
            },
            "exfil": {
                "enabled": self._safe_bool(exfil_src.get("enabled"), qd["exfil"]["enabled"]),
                "window_sec": self._safe_int(exfil_src.get("window_sec"), qd["exfil"]["window_sec"], 10, 86400),
                "min_bytes": self._safe_int(exfil_src.get("min_bytes"), qd["exfil"]["min_bytes"], 1, 10_000_000_000),
                "cooldown_sec": self._safe_int(exfil_src.get("cooldown_sec"), qd["exfil"]["cooldown_sec"], 1, 86400),
                "severity": _sev(exfil_src.get("severity"), qd["exfil"]["severity"]),
            },
            "cyber_threat": {
                "enabled": self._safe_bool(cyber_src.get("enabled"), qd["cyber_threat"]["enabled"]),
                "window_sec": self._safe_int(cyber_src.get("window_sec"), qd["cyber_threat"]["window_sec"], 10, 86400),
                "min_unique_dsts": self._safe_int(
                    cyber_src.get("min_unique_dsts"), qd["cyber_threat"]["min_unique_dsts"], 1, 100000
                ),
                "min_bytes": self._safe_int(cyber_src.get("min_bytes"), qd["cyber_threat"]["min_bytes"], 1, 10_000_000_000),
                "require_scan_and_exfil": self._safe_bool(
                    cyber_src.get("require_scan_and_exfil"), qd["cyber_threat"]["require_scan_and_exfil"]
                ),
                "cooldown_sec": self._safe_int(cyber_src.get("cooldown_sec"), qd["cyber_threat"]["cooldown_sec"], 1, 86400),
                "severity": _sev(cyber_src.get("severity"), qd["cyber_threat"]["severity"]),
            },
        }

        adv_src = cfg.get("advanced_rules") if isinstance(cfg.get("advanced_rules"), list) else []
        advanced_rules = []
        allowed_metrics = {"unique_ports", "unique_dsts", "total_bytes", "flows", "syn_count", "rst_count", "ack_count"}
        allowed_ops = {">", ">=", "<", "<=", "==", "!="}
        for idx, rule in enumerate(adv_src[:100]):
            if not isinstance(rule, dict):
                continue
            conditions_src = rule.get("conditions") if isinstance(rule.get("conditions"), list) else []
            conditions = []
            for cond in conditions_src[:20]:
                if not isinstance(cond, dict):
                    continue
                metric = str(cond.get("metric") or "").strip()
                op = str(cond.get("op") or "").strip()
                if metric not in allowed_metrics or op not in allowed_ops:
                    continue
                conditions.append(
                    {
                        "metric": metric,
                        "op": op,
                        "value": self._safe_int(cond.get("value"), 0, -10_000_000_000, 10_000_000_000),
                    }
                )
            if not conditions:
                continue

            logic = str(rule.get("logic") or "and").strip().lower()
            if logic not in {"and", "or"}:
                logic = "and"
            rid = str(rule.get("id") or f"rule_{idx+1}").strip()[:64]
            name = str(rule.get("name") or rid).strip()[:128]
            advanced_rules.append(
                {
                    "id": rid,
                    "name": name,
                    "enabled": self._safe_bool(rule.get("enabled"), True),
                    "severity": _sev(rule.get("severity"), "medium"),
                    "window_sec": self._safe_int(rule.get("window_sec"), self.window_sec, 10, 86400),
                    "cooldown_sec": self._safe_int(rule.get("cooldown_sec"), self.cooldown_sec, 1, 86400),
                    "logic": logic,
                    "conditions": conditions,
                    "tags": [str(t).strip()[:32] for t in (rule.get("tags") or []) if str(t).strip()][:8],
                }
            )

        return {"quick": quick, "advanced_rules": advanced_rules}

    def load_setup_file(self, force: bool = False):
        now = time.time()
        if not force and (now - self._last_setup_reload_ts) < self.rules_reload_sec:
            return
        self._last_setup_reload_ts = now

        try:
            stat = os.stat(self.setup_file)
        except FileNotFoundError:
            return
        except OSError as exc:
            self.logger.warning("alert_setup_file_stat_failed file=%s error=%s", self.setup_file, exc)
            return

        if not force and self._setup_mtime is not None and stat.st_mtime <= self._setup_mtime:
            return

        try:
            with open(self.setup_file, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                safe = self._sanitize_setup(cfg)
                self.quick = safe["quick"]
                self.advanced_rules = safe["advanced_rules"]
                self._setup_mtime = stat.st_mtime
        except Exception as exc:
            self.logger.warning("alert_setup_file_load_failed file=%s error=%s", self.setup_file, exc)

    def save_setup(self, cfg: dict):
        safe = self._sanitize_setup(cfg if isinstance(cfg, dict) else {})
        try:
            with open(self.setup_file, "w", encoding="utf-8") as f:
                json.dump(safe, f, indent=2)
            self.quick = safe["quick"]
            self.advanced_rules = safe["advanced_rules"]
            self._setup_mtime = os.stat(self.setup_file).st_mtime
        except Exception as exc:
            self.logger.warning("alert_setup_file_save_failed file=%s error=%s", self.setup_file, exc)
        return self.get_setup_public()

    def _apply_rules_json(self, raw_json: str, source: str):
        try:
            cfg = json.loads(raw_json)
            if isinstance(cfg, dict):
                self._apply_rules_dict(cfg, source=source)
        except Exception as exc:
            self.logger.warning("invalid_alert_rules_json source=%s error=%s", source, exc)

    def load_rules_file(self, force: bool = False):
        now = time.time()
        if not force and (now - self._last_rules_reload_ts) < self.rules_reload_sec:
            return
        self._last_rules_reload_ts = now

        try:
            stat = os.stat(self.rules_file)
        except FileNotFoundError:
            return
        except OSError as exc:
            self.logger.warning("alert_rules_file_stat_failed file=%s error=%s", self.rules_file, exc)
            return

        if not force and self._rules_mtime is not None and stat.st_mtime <= self._rules_mtime:
            return

        try:
            with open(self.rules_file, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                self._apply_rules_dict(cfg, source=self.rules_file)
                self._rules_mtime = stat.st_mtime
        except Exception as exc:
            self.logger.warning("alert_rules_file_load_failed file=%s error=%s", self.rules_file, exc)

    def _cleanup(self, src_ip: str, now_ts: int):
        q = self.by_src[src_ip]
        cutoff = now_ts - self.window_sec
        while q and q[0]["ts"] < cutoff:
            q.popleft()
        if not q:
            self.by_src.pop(src_ip, None)

    def _cooldown_ok(self, key: tuple[str, str], now_ts: int, cooldown_sec: int | None = None) -> bool:
        last = self.last_alert_ts.get(key, 0)
        cd = self.cooldown_sec if cooldown_sec is None else max(1, int(cooldown_sec))
        return (now_ts - last) >= cd

    def _mark_alert(self, key: tuple[str, str], now_ts: int):
        self.last_alert_ts[key] = now_ts

    def _op_eval(self, left: int, op: str, right: int) -> bool:
        if op == ">":
            return left > right
        if op == ">=":
            return left >= right
        if op == "<":
            return left < right
        if op == "<=":
            return left <= right
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        return False

    def _flag_set(self, flag_value: int, mask: int) -> bool:
        try:
            return (int(flag_value) & mask) != 0
        except (TypeError, ValueError):
            return False

    def process(self, payload: dict):
        self.load_rules_file(force=False)
        self.load_setup_file(force=False)

        src_ip = payload.get("src_ip")
        dst_ip = payload.get("dst_ip")
        if not src_ip or not dst_ip:
            return []

        now_ts = int(payload.get("unix_secs") or time.time())
        dst_port = payload.get("dst_port")
        in_bytes = int(payload.get("in_bytes") or 0)
        self.by_src[src_ip].append(
            {
                "ts": now_ts,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "bytes": in_bytes,
                "tcp_flags": payload.get("tcp_flags"),
            }
        )

        self._cleanup(src_ip, now_ts)
        q = self.by_src.get(src_ip)
        if not q:
            return []

        unique_ports = {x["dst_port"] for x in q if x.get("dst_port") is not None}
        unique_dsts = {x["dst_ip"] for x in q if x.get("dst_ip")}
        total_bytes = sum(int(x.get("bytes") or 0) for x in q)
        flows = len(q)
        syn_count = sum(1 for x in q if self._flag_set(x.get("tcp_flags"), 0x02))
        ack_count = sum(1 for x in q if self._flag_set(x.get("tcp_flags"), 0x10))
        rst_count = sum(1 for x in q if self._flag_set(x.get("tcp_flags"), 0x04))
        stats = {
            "unique_ports": len(unique_ports),
            "unique_dsts": len(unique_dsts),
            "total_bytes": total_bytes,
            "flows": flows,
            "syn_count": syn_count,
            "ack_count": ack_count,
            "rst_count": rst_count,
        }

        out = []
        scan_cfg = self.quick.get("scan", {})
        exfil_cfg = self.quick.get("exfil", {})
        cyber_cfg = self.quick.get("cyber_threat", {})

        scan_hit = (
            bool(scan_cfg.get("enabled", True))
            and stats["flows"] > 0
            and (stats["unique_ports"] >= int(scan_cfg.get("min_unique_ports", self.min_unique_ports))
                 or stats["unique_dsts"] >= int(scan_cfg.get("min_unique_dsts", self.min_unique_dsts)))
        )
        scan_key = ("scan_quick", src_ip)
        if scan_hit and self._cooldown_ok(scan_key, now_ts, int(scan_cfg.get("cooldown_sec", self.cooldown_sec))):
            self._mark_alert(scan_key, now_ts)
            out.append(
                {
                    "type": "scan_suspected",
                    "severity": str(scan_cfg.get("severity", "medium")),
                    "ts": now_ts,
                    "src_ip": src_ip,
                    "unique_ports": stats["unique_ports"],
                    "unique_dsts": stats["unique_dsts"],
                    "window_sec": int(scan_cfg.get("window_sec", self.window_sec)),
                    "rule_id": "quick.scan",
                }
            )

        exfil_hit = (
            bool(exfil_cfg.get("enabled", True))
            and stats["total_bytes"] >= int(exfil_cfg.get("min_bytes", self.exfil_min_bytes))
        )
        exfil_key = ("exfil_quick", src_ip)
        if exfil_hit and self._cooldown_ok(exfil_key, now_ts, int(exfil_cfg.get("cooldown_sec", self.cooldown_sec))):
            self._mark_alert(exfil_key, now_ts)
            out.append(
                {
                    "type": "exfil_suspected",
                    "severity": str(exfil_cfg.get("severity", "high")),
                    "ts": now_ts,
                    "src_ip": src_ip,
                    "bytes_window": stats["total_bytes"],
                    "window_sec": int(exfil_cfg.get("window_sec", self.window_sec)),
                    "rule_id": "quick.exfil",
                }
            )

        cyber_hit_base = (
            stats["unique_dsts"] >= int(cyber_cfg.get("min_unique_dsts", max(10, self.min_unique_dsts)))
            and stats["total_bytes"] >= int(cyber_cfg.get("min_bytes", max(5_000_000, self.exfil_min_bytes // 5)))
        )
        require_combo = bool(cyber_cfg.get("require_scan_and_exfil", True))
        cyber_hit = bool(cyber_cfg.get("enabled", True)) and (scan_hit and exfil_hit if require_combo else cyber_hit_base)
        cyber_key = ("cyber_quick", src_ip)
        if cyber_hit and self._cooldown_ok(cyber_key, now_ts, int(cyber_cfg.get("cooldown_sec", max(self.cooldown_sec, 180)))):
            self._mark_alert(cyber_key, now_ts)
            out.append(
                {
                    "type": "cyber_threat_suspected",
                    "severity": str(cyber_cfg.get("severity", "high")),
                    "ts": now_ts,
                    "src_ip": src_ip,
                    "unique_dsts": stats["unique_dsts"],
                    "bytes_window": stats["total_bytes"],
                    "window_sec": int(cyber_cfg.get("window_sec", self.window_sec)),
                    "rule_id": "quick.cyber_threat",
                }
            )

        for rule in self.advanced_rules:
            if not bool(rule.get("enabled", True)):
                continue
            conditions = rule.get("conditions") if isinstance(rule.get("conditions"), list) else []
            if not conditions:
                continue
            results = []
            for cond in conditions:
                metric = str(cond.get("metric") or "")
                op = str(cond.get("op") or "")
                val = int(cond.get("value") or 0)
                left = int(stats.get(metric, 0))
                results.append(self._op_eval(left, op, val))
            logic = str(rule.get("logic") or "and").lower()
            matched = any(results) if logic == "or" else all(results)
            if not matched:
                continue
            rid = str(rule.get("id") or "rule")
            rkey = (f"adv:{rid}", src_ip)
            if not self._cooldown_ok(rkey, now_ts, int(rule.get("cooldown_sec", self.cooldown_sec))):
                continue
            self._mark_alert(rkey, now_ts)
            out.append(
                {
                    "type": "advanced_rule_match",
                    "severity": str(rule.get("severity") or "medium"),
                    "ts": now_ts,
                    "src_ip": src_ip,
                    "rule_id": rid,
                    "rule_name": str(rule.get("name") or rid),
                    "window_sec": int(rule.get("window_sec", self.window_sec)),
                    "stats": stats,
                    "tags": rule.get("tags") or [],
                }
            )

        return out

    def backtest(self, flows: list[dict], start_unix: int, end_unix: int, max_alerts: int = 5000) -> dict:
        flows = sorted([f for f in flows if isinstance(f, dict)], key=lambda x: (int(x.get("unix_secs") or 0), int(x.get("id") or 0)))
        by_src = defaultdict(deque)
        last_alert_ts = {}
        alerts = []
        counts_by_rule = defaultdict(int)
        counts_by_type = defaultdict(int)
        src_counts = defaultdict(int)

        quick = self.quick
        adv = self.advanced_rules
        max_window = 10
        for qk in ("scan", "exfil", "cyber_threat"):
            if isinstance(quick.get(qk), dict):
                max_window = max(max_window, int(quick[qk].get("window_sec") or self.window_sec))
        for r in adv:
            if isinstance(r, dict):
                max_window = max(max_window, int(r.get("window_sec") or self.window_sec))

        def _cooldown_ok_local(key: tuple[str, str], now_ts: int, cooldown_sec: int) -> bool:
            last = int(last_alert_ts.get(key, 0))
            return (now_ts - last) >= max(1, int(cooldown_sec))

        def _mark_local(key: tuple[str, str], now_ts: int):
            last_alert_ts[key] = now_ts

        for flow in flows:
            src_ip = flow.get("src_ip")
            dst_ip = flow.get("dst_ip")
            if not src_ip or not dst_ip:
                continue
            now_ts = int(flow.get("unix_secs") or 0)
            if now_ts <= 0:
                continue

            q = by_src[src_ip]
            q.append(
                {
                    "ts": now_ts,
                    "dst_ip": dst_ip,
                    "dst_port": flow.get("dst_port"),
                    "bytes": int(flow.get("in_bytes") or 0),
                    "tcp_flags": flow.get("tcp_flags"),
                }
            )

            cutoff = now_ts - max_window
            while q and int(q[0].get("ts") or 0) < cutoff:
                q.popleft()

            def _stats_for_window(window_sec: int) -> dict:
                sub_cutoff = now_ts - max(1, int(window_sec))
                sub = [e for e in q if int(e.get("ts") or 0) >= sub_cutoff]
                unique_ports = {e.get("dst_port") for e in sub if e.get("dst_port") is not None}
                unique_dsts = {e.get("dst_ip") for e in sub if e.get("dst_ip")}
                total_bytes = sum(int(e.get("bytes") or 0) for e in sub)
                syn_count = sum(1 for e in sub if self._flag_set(e.get("tcp_flags"), 0x02))
                ack_count = sum(1 for e in sub if self._flag_set(e.get("tcp_flags"), 0x10))
                rst_count = sum(1 for e in sub if self._flag_set(e.get("tcp_flags"), 0x04))
                return {
                    "flows": len(sub),
                    "unique_ports": len(unique_ports),
                    "unique_dsts": len(unique_dsts),
                    "total_bytes": total_bytes,
                    "syn_count": syn_count,
                    "ack_count": ack_count,
                    "rst_count": rst_count,
                }

            scan_cfg = quick.get("scan", {})
            exfil_cfg = quick.get("exfil", {})
            cyber_cfg = quick.get("cyber_threat", {})

            scan_stats = _stats_for_window(int(scan_cfg.get("window_sec", self.window_sec)))
            exfil_stats = _stats_for_window(int(exfil_cfg.get("window_sec", self.window_sec)))
            cyber_stats = _stats_for_window(int(cyber_cfg.get("window_sec", self.window_sec)))

            scan_hit = (
                bool(scan_cfg.get("enabled", True))
                and scan_stats["flows"] > 0
                and (scan_stats["unique_ports"] >= int(scan_cfg.get("min_unique_ports", self.min_unique_ports))
                     or scan_stats["unique_dsts"] >= int(scan_cfg.get("min_unique_dsts", self.min_unique_dsts)))
            )
            exfil_hit = bool(exfil_cfg.get("enabled", True)) and exfil_stats["total_bytes"] >= int(
                exfil_cfg.get("min_bytes", self.exfil_min_bytes)
            )
            cyber_hit_base = (
                cyber_stats["unique_dsts"] >= int(cyber_cfg.get("min_unique_dsts", max(10, self.min_unique_dsts)))
                and cyber_stats["total_bytes"] >= int(cyber_cfg.get("min_bytes", max(5_000_000, self.exfil_min_bytes // 5)))
            )
            cyber_hit = bool(cyber_cfg.get("enabled", True)) and (
                (scan_hit and exfil_hit) if bool(cyber_cfg.get("require_scan_and_exfil", True)) else cyber_hit_base
            )

            if scan_hit:
                key = ("scan_quick", src_ip)
                if _cooldown_ok_local(key, now_ts, int(scan_cfg.get("cooldown_sec", self.cooldown_sec))):
                    _mark_local(key, now_ts)
                    alert = {
                        "type": "scan_suspected",
                        "severity": str(scan_cfg.get("severity", "medium")),
                        "ts": now_ts,
                        "src_ip": src_ip,
                        "rule_id": "quick.scan",
                    }
                    alerts.append(alert)
            if exfil_hit:
                key = ("exfil_quick", src_ip)
                if _cooldown_ok_local(key, now_ts, int(exfil_cfg.get("cooldown_sec", self.cooldown_sec))):
                    _mark_local(key, now_ts)
                    alert = {
                        "type": "exfil_suspected",
                        "severity": str(exfil_cfg.get("severity", "high")),
                        "ts": now_ts,
                        "src_ip": src_ip,
                        "rule_id": "quick.exfil",
                    }
                    alerts.append(alert)
            if cyber_hit:
                key = ("cyber_quick", src_ip)
                if _cooldown_ok_local(key, now_ts, int(cyber_cfg.get("cooldown_sec", max(self.cooldown_sec, 180)))):
                    _mark_local(key, now_ts)
                    alert = {
                        "type": "cyber_threat_suspected",
                        "severity": str(cyber_cfg.get("severity", "high")),
                        "ts": now_ts,
                        "src_ip": src_ip,
                        "rule_id": "quick.cyber_threat",
                    }
                    alerts.append(alert)

            for rule in adv:
                if not bool(rule.get("enabled", True)):
                    continue
                rstats = _stats_for_window(int(rule.get("window_sec", self.window_sec)))
                conditions = rule.get("conditions") if isinstance(rule.get("conditions"), list) else []
                if not conditions:
                    continue
                checks = []
                for cond in conditions:
                    metric = str(cond.get("metric") or "")
                    op = str(cond.get("op") or "")
                    value = int(cond.get("value") or 0)
                    checks.append(self._op_eval(int(rstats.get(metric, 0)), op, value))
                matched = any(checks) if str(rule.get("logic") or "and").lower() == "or" else all(checks)
                if not matched:
                    continue
                rid = str(rule.get("id") or "rule")
                key = (f"adv:{rid}", src_ip)
                if not _cooldown_ok_local(key, now_ts, int(rule.get("cooldown_sec", self.cooldown_sec))):
                    continue
                _mark_local(key, now_ts)
                alert = {
                    "type": "advanced_rule_match",
                    "severity": str(rule.get("severity") or "medium"),
                    "ts": now_ts,
                    "src_ip": src_ip,
                    "rule_id": rid,
                    "rule_name": str(rule.get("name") or rid),
                }
                alerts.append(alert)

            if len(alerts) >= max_alerts:
                break

        for a in alerts:
            rk = str(a.get("rule_id") or a.get("type") or "unknown")
            counts_by_rule[rk] += 1
            counts_by_type[str(a.get("type") or "unknown")] += 1
            src_counts[str(a.get("src_ip") or "?")] += 1

        top_srcs = sorted(
            [{"src_ip": k, "hits": v} for k, v in src_counts.items()],
            key=lambda x: x["hits"],
            reverse=True,
        )[:20]

        return {
            "start_unix": int(start_unix),
            "end_unix": int(end_unix),
            "flows_evaluated": len(flows),
            "alerts_emitted": len(alerts),
            "counts_by_rule": dict(sorted(counts_by_rule.items(), key=lambda x: x[1], reverse=True)),
            "counts_by_type": dict(sorted(counts_by_type.items(), key=lambda x: x[1], reverse=True)),
            "top_sources": top_srcs,
            "sample_alerts": alerts[:100],
        }



