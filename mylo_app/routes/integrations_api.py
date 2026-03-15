from flask import Blueprint, jsonify, request


def create_integrations_blueprint(
    *,
    webhook_engine,
    threat_intel_engine,
    host_profiler_engine,
    trace_path_engine,
    app_settings_engine,
    agent_ops_engine,
    safe_int_arg,
):
    bp = Blueprint("integrations_api", __name__)

    @bp.get("/api/integrations/webhook")
    def api_webhook_config():
        return jsonify(webhook_engine.get_public())

    @bp.post("/api/integrations/webhook")
    def api_webhook_config_update():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        if isinstance(body.get("config"), dict):
            body = body["config"]
        cfg = webhook_engine.update_config(body, persist=True)
        return jsonify({"ok": True, "config": cfg})

    @bp.post("/api/integrations/webhook/test")
    def api_webhook_test():
        body = request.get_json(silent=True, force=True) or {}
        payload = body.get("payload") if isinstance(body, dict) else None
        result = webhook_engine.send_test(payload=payload if isinstance(payload, dict) else None)
        return jsonify(result), (200 if result.get("ok") else 400)

    @bp.get("/api/threat-intel/config")
    def api_threat_intel_config():
        return jsonify(threat_intel_engine.get_config_public())

    @bp.post("/api/threat-intel/config")
    def api_threat_intel_config_update():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        if isinstance(body.get("config"), dict):
            body = body["config"]
        public_cfg = threat_intel_engine.update_config(body, persist=True)
        return jsonify({"ok": True, "config": public_cfg})

    @bp.get("/api/threat-intel/ip")
    def api_threat_intel_ip():
        ip = (request.args.get("ip") or "").strip()
        if not ip:
            return jsonify({"ok": False, "error": "missing_ip"}), 400
        force = str(request.args.get("refresh") or "").strip().lower() in {"1", "true", "yes"}
        out = threat_intel_engine.lookup_ip(ip, force_refresh=force)
        return jsonify(out), (200 if out.get("ok") else 400)

    @bp.get("/api/host-profile/ip")
    def api_host_profile_ip():
        ip = (request.args.get("ip") or "").strip()
        if not ip:
            return jsonify({"ok": False, "error": "missing_ip"}), 400
        force = str(request.args.get("refresh") or "").strip().lower() in {"1", "true", "yes"}
        out = host_profiler_engine.profile_ip(ip, force_refresh=force)
        return jsonify(out), (200 if out.get("ok") else 400)

    @bp.get("/api/trace/path")
    def api_trace_path():
        ip = (request.args.get("ip") or "").strip()
        if not ip:
            return jsonify({"ok": False, "error": "missing_ip"}), 400
        force = str(request.args.get("refresh") or "").strip().lower() in {"1", "true", "yes"}
        out = trace_path_engine.get_path(ip, refresh=force)
        return jsonify(out), (200 if out.get("ok") else 400)

    @bp.get("/api/app-settings")
    def api_app_settings():
        return jsonify(app_settings_engine.get_public())

    @bp.post("/api/app-settings")
    def api_app_settings_update():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        if isinstance(body.get("settings"), dict):
            body = body["settings"]
        new_settings = app_settings_engine.update_settings(body, persist=True)
        return jsonify({"ok": True, "settings": new_settings})

    @bp.get("/api/agent/state")
    def api_agent_state():
        return jsonify({"ok": True, "state": agent_ops_engine.get_state()})

    @bp.get("/api/agent/findings")
    def api_agent_findings():
        limit = safe_int_arg(request.args.get("limit"), 50, 1, 500)
        return jsonify({"ok": True, "items": agent_ops_engine.list_findings(limit=limit)})

    return bp


def register_integrations_blueprint(app, **deps):
    app.register_blueprint(create_integrations_blueprint(**deps))
