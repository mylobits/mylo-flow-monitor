import json

from flask import Blueprint, jsonify, request


def create_mcp_blueprint(
    *,
    mcp_gateway,
    safe_int_arg,
    build_manifest,
    invoke_tool,
    logger,
):
    bp = Blueprint("mcp_api", __name__)

    @bp.get("/api/mcp/autodiscovery")
    def api_mcp_autodiscovery():
        ok, role_or_error = mcp_gateway.authenticate(request)
        if not ok:
            return jsonify({"ok": False, "error": role_or_error, "manifest": build_manifest(role="anonymous")}), 401
        return jsonify({"ok": True, "manifest": build_manifest(role=role_or_error)})

    @bp.get("/api/mcp/capabilities")
    def api_mcp_capabilities():
        ok, role_or_error = mcp_gateway.authenticate(request)
        if not ok:
            return jsonify({"ok": False, "error": role_or_error}), 401
        return jsonify({"ok": True, "role": role_or_error, "capabilities": mcp_gateway.get_capabilities()})

    @bp.post("/api/mcp/invoke")
    def api_mcp_invoke():
        ok, role_or_error = mcp_gateway.authenticate(request)
        if not ok:
            return jsonify({"ok": False, "error": role_or_error}), 401

        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            try:
                raw = request.data.decode("utf-8", errors="replace")
                body = json.loads(raw) if raw else {}
            except Exception:
                body = {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        tool = str(body.get("tool") or "").strip()
        args = body.get("args") if isinstance(body.get("args"), dict) else {}
        role = role_or_error

        if not mcp_gateway.can_invoke(role, tool):
            mcp_gateway.add_audit(role, tool, ok=False, args=args, error="forbidden_tool")
            return jsonify({"ok": False, "error": "forbidden_tool"}), 403

        try:
            result = invoke_tool(tool, args)
            mcp_gateway.add_audit(role, tool, ok=bool(result.get("ok")), args=args, error=result.get("error"))
            status = 200 if result.get("ok") else 400
            return jsonify(result), status
        except Exception as exc:
            logger.exception("mcp_invoke_failed tool=%s error=%s", tool, exc)
            mcp_gateway.add_audit(role, tool, ok=False, args=args, error="exception")
            return jsonify({"ok": False, "error": "invoke_failed"}), 500

    @bp.get("/api/mcp/audit")
    def api_mcp_audit():
        ok, role_or_error = mcp_gateway.authenticate(request)
        if not ok:
            return jsonify({"ok": False, "error": role_or_error}), 401
        if role_or_error not in {"admin", "editor"}:
            return jsonify({"ok": False, "error": "forbidden"}), 403
        limit = safe_int_arg(request.args.get("limit"), 50, 1, 500)
        return jsonify({"ok": True, "items": mcp_gateway.get_audit(limit=limit)})

    @bp.get("/api/mcp/config")
    def api_mcp_config_get():
        ok, role_or_error = mcp_gateway.authenticate(request)
        if not ok:
            return jsonify({"ok": False, "error": role_or_error}), 401
        if role_or_error != "admin":
            return jsonify({"ok": False, "error": "forbidden"}), 403
        return jsonify({"ok": True, "config": mcp_gateway.get_public_config()})

    @bp.post("/api/mcp/config")
    def api_mcp_config_update():
        ok, role_or_error = mcp_gateway.authenticate(request)
        if not ok:
            return jsonify({"ok": False, "error": role_or_error}), 401
        if role_or_error != "admin":
            return jsonify({"ok": False, "error": "forbidden"}), 403
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        cfg = body.get("config") if isinstance(body.get("config"), dict) else body
        return jsonify({"ok": True, "config": mcp_gateway.update_config(cfg, persist=True)})

    return bp


def register_mcp_blueprint(app, **deps):
    app.register_blueprint(create_mcp_blueprint(**deps))
