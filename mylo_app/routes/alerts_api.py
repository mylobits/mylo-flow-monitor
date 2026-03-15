import json
import time

from flask import Blueprint, jsonify, request


def create_alerts_blueprint(
    *,
    alert_engine,
    storage,
    alerts_recent,
    safe_int_arg,
    alert_history_size,
    logger,
):
    bp = Blueprint("alerts_api", __name__)

    @bp.get("/api/alerts")
    def api_alerts():
        limit = safe_int_arg(request.args.get("limit"), 50, 1, alert_history_size)
        return jsonify(list(alerts_recent)[-limit:])

    @bp.get("/api/alerts/rules")
    def api_alert_rules():
        return jsonify(alert_engine.as_dict())

    @bp.post("/api/alerts/rules")
    def api_alert_rules_update():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        if isinstance(body.get("rules"), dict):
            body = body["rules"]

        def _safe_to_int(v, fallback: int) -> int:
            try:
                return int(v)
            except (TypeError, ValueError):
                return fallback

        safe_cfg = {
            "window_sec": _safe_to_int(body.get("window_sec"), alert_engine.window_sec),
            "scan_min_unique_ports": _safe_to_int(body.get("scan_min_unique_ports"), alert_engine.min_unique_ports),
            "scan_min_unique_dsts": _safe_to_int(body.get("scan_min_unique_dsts"), alert_engine.min_unique_dsts),
            "exfil_min_bytes": _safe_to_int(body.get("exfil_min_bytes"), alert_engine.exfil_min_bytes),
            "cooldown_sec": _safe_to_int(body.get("cooldown_sec"), alert_engine.cooldown_sec),
        }

        for k in list(safe_cfg.keys()):
            safe_cfg[k] = max(1, safe_cfg[k])

        try:
            with open(alert_engine.rules_file, "w", encoding="utf-8") as f:
                json.dump(safe_cfg, f, indent=2)
            alert_engine.load_rules_file(force=True)
            current_setup = alert_engine.get_setup_public()
            quick = current_setup.get("quick", {})
            if isinstance(quick.get("scan"), dict):
                quick["scan"]["window_sec"] = safe_cfg["window_sec"]
                quick["scan"]["min_unique_ports"] = safe_cfg["scan_min_unique_ports"]
                quick["scan"]["min_unique_dsts"] = safe_cfg["scan_min_unique_dsts"]
                quick["scan"]["cooldown_sec"] = safe_cfg["cooldown_sec"]
            if isinstance(quick.get("exfil"), dict):
                quick["exfil"]["window_sec"] = safe_cfg["window_sec"]
                quick["exfil"]["min_bytes"] = safe_cfg["exfil_min_bytes"]
                quick["exfil"]["cooldown_sec"] = safe_cfg["cooldown_sec"]
            alert_engine.save_setup({"quick": quick, "advanced_rules": current_setup.get("advanced_rules", [])})
            return jsonify({"ok": True, "rules": alert_engine.as_dict()})
        except Exception as exc:
            logger.exception("alert_rules_save_failed error=%s", exc)
            return jsonify({"ok": False, "error": "save_failed"}), 500

    @bp.get("/api/alerts/setup")
    def api_alert_setup():
        return jsonify(alert_engine.get_setup_public())

    @bp.post("/api/alerts/setup")
    def api_alert_setup_update():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        if isinstance(body.get("setup"), dict):
            body = body["setup"]
        out = alert_engine.save_setup(body)
        return jsonify({"ok": True, "setup": out})

    @bp.get("/api/alerts/rule-stats")
    def api_alert_rule_stats():
        window_sec = safe_int_arg(request.args.get("window_sec"), 3600, 60, 7 * 86400)
        limit = safe_int_arg(request.args.get("limit"), 50, 1, 500)
        return jsonify(storage.get_alert_rule_stats(window_sec=window_sec, limit=limit))

    @bp.post("/api/alerts/backtest")
    def api_alerts_backtest():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400

        end_unix = safe_int_arg(body.get("end_unix"), int(time.time()), 1, 4_000_000_000)
        start_unix = safe_int_arg(body.get("start_unix"), max(1, end_unix - 3600), 1, 4_000_000_000)
        if start_unix > end_unix:
            start_unix, end_unix = end_unix, start_unix
        limit = safe_int_arg(body.get("limit"), 100000, 1000, 500000)
        max_alerts = safe_int_arg(body.get("max_alerts"), 5000, 100, 50000)

        flows = storage.fetch_flows_range_with_limit(start_unix, end_unix, limit=limit)
        report = alert_engine.backtest(flows, start_unix=start_unix, end_unix=end_unix, max_alerts=max_alerts)
        report["ok"] = True
        return jsonify(report)

    return bp


def register_alerts_blueprint(app, **deps):
    app.register_blueprint(create_alerts_blueprint(**deps))
