import ipaddress
import json
import logging
import os
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque

from flask import Flask, jsonify, render_template, request
from flask_socketio import SocketIO

import storage
from mylo_app.bootstrap import run_web, start_runtime
from mylo_app.engines.mcp_gateway_engine import McpGatewayEngine
from mylo_app.factories.runtime_factory import RuntimeConfig, build_runtime_components
from mylo_app.routes.alerts_api import register_alerts_blueprint
from mylo_app.routes.integrations_api import register_integrations_blueprint
from mylo_app.routes.mcp_api import register_mcp_blueprint
from mylo_app.routes.traffic_api import register_traffic_blueprint
from mylo_app.services.analytics_core import build_analytics_payload as build_analytics_payload_core
from mylo_app.services.autodiscovery import build_mcp_autodiscovery_manifest as build_mcp_autodiscovery_manifest_core
from mylo_app.services.suspicious_catalog import build_suspicious_ips_catalog as build_suspicious_ips_catalog_service
from mylo_app.services.zone_integrity import build_zone_integrity_report as build_zone_integrity_report_service
from mylo_app.services.zone_publisher import publish_zone_integrity_findings as publish_zone_integrity_findings_service

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")


def setup_logging() -> logging.Logger:
    log_level = os.getenv("MYLO_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    return logging.getLogger("mylo.app")


LOGGER = setup_logging()


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        LOGGER.warning("invalid_int_env name=%s value=%s default=%s", name, value, default)
        return default


def _env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return float(value)
    except ValueError:
        LOGGER.warning("invalid_float_env name=%s value=%s default=%s", name, value, default)
        return default


def _safe_int_arg(arg_value: str | None, default: int, min_value: int, max_value: int) -> int:
    try:
        parsed = int(arg_value) if arg_value is not None else default
    except (TypeError, ValueError):
        parsed = default
    return max(min_value, min(max_value, parsed))


# --- CONFIG ---
PUERTO_NETFLOW = _env_int("MYLO_NETFLOW_PORT", 2056)
PATH_GEOIP = os.getenv("MYLO_GEOIP_PATH", "geoip/GeoLite2-City.mmdb")
WEB_HOST = os.getenv("MYLO_WEB_HOST", "0.0.0.0")
WEB_PORT = _env_int("MYLO_WEB_PORT", 5000)
SOCKET_RCVBUF = _env_int("MYLO_SOCKET_RCVBUF", 4 * 1024 * 1024)
RECVFROM_SIZE = _env_int("MYLO_RECVFROM_SIZE", 8192)
TEMPLATE_TTL_SEC = _env_int("MYLO_TEMPLATE_TTL_SEC", 1800)

MI_LAT = _env_float("MYLO_LOCAL_LAT", 18.48)
MI_LON = _env_float("MYLO_LOCAL_LON", -69.93)

ANALYTICS_DEFAULT_WINDOW_SEC = _env_int("MYLO_ANALYTICS_WINDOW_SEC", 300)
ANALYTICS_DEFAULT_LIMIT = _env_int("MYLO_ANALYTICS_LIMIT", 10)

ALERT_WINDOW_SEC = _env_int("MYLO_ALERT_WINDOW_SEC", 60)
ALERT_SCAN_MIN_UNIQUE_PORTS = _env_int("MYLO_ALERT_SCAN_MIN_UNIQUE_PORTS", 20)
ALERT_SCAN_MIN_UNIQUE_DSTS = _env_int("MYLO_ALERT_SCAN_MIN_UNIQUE_DSTS", 15)
ALERT_EXFIL_MIN_BYTES = _env_int("MYLO_ALERT_EXFIL_MIN_BYTES", 50_000_000)
ALERT_COOLDOWN_SEC = _env_int("MYLO_ALERT_COOLDOWN_SEC", 120)
ALERT_HISTORY_SIZE = _env_int("MYLO_ALERT_HISTORY_SIZE", 200)
ALERT_RULES_FILE = os.getenv("MYLO_ALERT_RULES_FILE", "alerts_rules.json")
ALERT_RULES_RELOAD_SEC = _env_int("MYLO_ALERT_RULES_RELOAD_SEC", 5)
ALERT_SETUP_FILE = os.getenv("MYLO_ALERT_SETUP_FILE", "alert_setup.json")
THREAT_INTEL_CONFIG_FILE = os.getenv("MYLO_THREAT_INTEL_CONFIG_FILE", "threat_intel_config.json")
WEBHOOK_CONFIG_FILE = os.getenv("MYLO_WEBHOOK_CONFIG_FILE", "webhook_config.json")
MCP_CONFIG_FILE = os.getenv("MYLO_MCP_CONFIG_FILE", "mcp_config.json")
AGENT_STATE_FILE = os.getenv("MYLO_AGENT_STATE_FILE", "agent_state.json")

DEFAULT_LOCAL_CIDRS = ",".join(
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.1/32",
    ]
)
LOCAL_CIDRS_RAW = os.getenv("MYLO_LOCAL_CIDRS", DEFAULT_LOCAL_CIDRS)
APP_SETTINGS_FILE = os.getenv("MYLO_APP_SETTINGS_FILE", "app_settings.json")
DEFAULT_HOST_PROFILER_PORTS = [22, 53, 80, 123, 161, 443, 445, 3389, 8080]


alerts_recent = deque(maxlen=ALERT_HISTORY_SIZE)


runtime_components = build_runtime_components(
    socketio=socketio,
    storage=storage,
    logger=LOGGER,
    cfg=RuntimeConfig(
        app_settings_file=APP_SETTINGS_FILE,
        local_cidrs_raw=LOCAL_CIDRS_RAW,
        default_local_cidrs=DEFAULT_LOCAL_CIDRS,
        default_host_profiler_ports=DEFAULT_HOST_PROFILER_PORTS,
        alert_window_sec=ALERT_WINDOW_SEC,
        alert_scan_min_unique_ports=ALERT_SCAN_MIN_UNIQUE_PORTS,
        alert_scan_min_unique_dsts=ALERT_SCAN_MIN_UNIQUE_DSTS,
        alert_exfil_min_bytes=ALERT_EXFIL_MIN_BYTES,
        alert_cooldown_sec=ALERT_COOLDOWN_SEC,
        alert_rules_file=ALERT_RULES_FILE,
        alert_setup_file=ALERT_SETUP_FILE,
        alert_rules_reload_sec=ALERT_RULES_RELOAD_SEC,
        threat_intel_config_file=THREAT_INTEL_CONFIG_FILE,
        webhook_config_file=WEBHOOK_CONFIG_FILE,
        mcp_config_file=MCP_CONFIG_FILE,
        agent_state_file=AGENT_STATE_FILE,
        geoip_path=PATH_GEOIP,
        local_lat=MI_LAT,
        local_lon=MI_LON,
        template_ttl_sec=TEMPLATE_TTL_SEC,
        recvfrom_size=RECVFROM_SIZE,
        socket_rcvbuf=SOCKET_RCVBUF,
        netflow_port=PUERTO_NETFLOW,
    ),
)

app_settings_engine = runtime_components["app_settings_engine"]
alert_engine = runtime_components["alert_engine"]
threat_intel_engine = runtime_components["threat_intel_engine"]
host_profiler_engine = runtime_components["host_profiler_engine"]
trace_path_engine = runtime_components["trace_path_engine"]
webhook_engine = runtime_components["webhook_engine"]
agent_ops_engine = runtime_components["agent_ops_engine"]
mcp_gateway = runtime_components["mcp_gateway"]
geoip_service = runtime_components["geoip_service"]
ingestion_service = runtime_components["ingestion_service"]


def calculate_pps():
    ingestion_service.calculate_pps_loop()


def build_enriched_payload(flow: dict):
    return ingestion_service.build_enriched_payload(flow)


def netflow_v9_collector():
    ingestion_service.collect_loop(alerts_recent)


def build_analytics_payload(window_sec: int, limit: int, protocol: str | None = None) -> dict:
    return build_analytics_payload_core(storage, alert_engine, window_sec, limit, protocol=protocol)


def build_suspicious_ips_catalog(
    window_sec: int = 900,
    limit: int = 30,
    flow_limit: int = 150000,
    include_intel: bool = False,
    intel_max: int = 5,
) -> dict:
    return build_suspicious_ips_catalog_service(
        storage=storage,
        alert_engine=alert_engine,
        app_settings_engine=app_settings_engine,
        threat_intel_engine=threat_intel_engine,
        window_sec=window_sec,
        limit=limit,
        flow_limit=flow_limit,
        include_intel=include_intel,
        intel_max=intel_max,
    )


def build_zone_integrity_report(
    window_sec: int = 1800,
    flow_limit: int = 150000,
    min_ip_hits: int = 20,
) -> dict:
    return build_zone_integrity_report_service(
        storage=storage,
        app_settings_engine=app_settings_engine,
        window_sec=window_sec,
        flow_limit=flow_limit,
        min_ip_hits=min_ip_hits,
    )


def publish_zone_integrity_findings(report: dict, author: str = "ZoneGuard Agent", max_items: int = 5) -> dict:
    return publish_zone_integrity_findings_service(
        report=report,
        agent_ops_engine=agent_ops_engine,
        author=author,
        max_items=max_items,
    )


def build_mcp_autodiscovery_manifest(role: str = "anonymous") -> dict:
    return build_mcp_autodiscovery_manifest_core(
        role=role,
        mcp_gateway_cls=McpGatewayEngine,
        web_host=WEB_HOST,
        web_port=WEB_PORT,
        netflow_port=PUERTO_NETFLOW,
    )


register_traffic_blueprint(
    app,
    storage=storage,
    safe_int_arg=_safe_int_arg,
    analytics_default_window_sec=ANALYTICS_DEFAULT_WINDOW_SEC,
    analytics_default_limit=ANALYTICS_DEFAULT_LIMIT,
    build_analytics_payload=build_analytics_payload,
    build_suspicious_ips_catalog=build_suspicious_ips_catalog,
    build_zone_integrity_report=build_zone_integrity_report,
    publish_zone_integrity_findings=publish_zone_integrity_findings,
    ingestion_service=ingestion_service,
)

register_alerts_blueprint(
    app,
    alert_engine=alert_engine,
    storage=storage,
    alerts_recent=alerts_recent,
    safe_int_arg=_safe_int_arg,
    alert_history_size=ALERT_HISTORY_SIZE,
    logger=LOGGER,
)

register_integrations_blueprint(
    app,
    webhook_engine=webhook_engine,
    threat_intel_engine=threat_intel_engine,
    host_profiler_engine=host_profiler_engine,
    trace_path_engine=trace_path_engine,
    app_settings_engine=app_settings_engine,
    agent_ops_engine=agent_ops_engine,
    safe_int_arg=_safe_int_arg,
)

def _mcp_invoke_tool(tool: str, args: dict) -> dict:
    tool = str(tool or "").strip()
    args = args if isinstance(args, dict) else {}

    if tool == "get_alert_setup":
        return {"ok": True, "result": alert_engine.get_setup_public()}
    if tool == "update_alert_setup":
        return {"ok": True, "result": alert_engine.save_setup(args.get("setup") if isinstance(args.get("setup"), dict) else args)}
    if tool == "get_rule_health":
        window_sec = _safe_int_arg(args.get("window_sec"), 3600, 60, 7 * 86400)
        limit = _safe_int_arg(args.get("limit"), 50, 1, 500)
        return {"ok": True, "result": storage.get_alert_rule_stats(window_sec=window_sec, limit=limit)}
    if tool == "run_backtest":
        end_unix = _safe_int_arg(args.get("end_unix"), int(time.time()), 1, 4_000_000_000)
        start_unix = _safe_int_arg(args.get("start_unix"), max(1, end_unix - 3600), 1, 4_000_000_000)
        if start_unix > end_unix:
            start_unix, end_unix = end_unix, start_unix
        limit = _safe_int_arg(args.get("limit"), 100000, 1000, 500000)
        max_alerts = _safe_int_arg(args.get("max_alerts"), 5000, 100, 50000)
        flows = storage.fetch_flows_range_with_limit(start_unix, end_unix, limit=limit)
        return {"ok": True, "result": alert_engine.backtest(flows, start_unix=start_unix, end_unix=end_unix, max_alerts=max_alerts)}
    if tool == "get_webhook_config":
        return {"ok": True, "result": webhook_engine.get_public()}
    if tool == "update_webhook_config":
        cfg = args.get("config") if isinstance(args.get("config"), dict) else args
        return {"ok": True, "result": webhook_engine.update_config(cfg, persist=True)}
    if tool == "test_webhook":
        payload = args.get("payload") if isinstance(args.get("payload"), dict) else None
        result = webhook_engine.send_test(payload=payload)
        return {"ok": bool(result.get("ok")), "result": result}
    if tool == "get_threat_intel_config":
        return {"ok": True, "result": threat_intel_engine.get_config_public()}
    if tool == "update_threat_intel_config":
        cfg = args.get("config") if isinstance(args.get("config"), dict) else args
        return {"ok": True, "result": threat_intel_engine.update_config(cfg, persist=True)}
    if tool == "lookup_ip_intel":
        ip = str(args.get("ip") or "").strip()
        if not ip:
            return {"ok": False, "error": "missing_ip"}
        refresh = str(args.get("refresh") or "").strip().lower() in {"1", "true", "yes"}
        result = threat_intel_engine.lookup_ip(ip, force_refresh=refresh)
        return {"ok": bool(result.get("ok")), "result": result}
    if tool == "lookup_host_profile":
        ip = str(args.get("ip") or "").strip()
        if not ip:
            return {"ok": False, "error": "missing_ip"}
        refresh = str(args.get("refresh") or "").strip().lower() in {"1", "true", "yes"}
        result = host_profiler_engine.profile_ip(ip, force_refresh=refresh)
        return {"ok": bool(result.get("ok")), "result": result}
    if tool == "lookup_trace_path":
        ip = str(args.get("ip") or "").strip()
        if not ip:
            return {"ok": False, "error": "missing_ip"}
        refresh = str(args.get("refresh") or "").strip().lower() in {"1", "true", "yes"}
        result = trace_path_engine.get_path(ip, refresh=refresh)
        return {"ok": bool(result.get("ok")), "result": result}
    if tool == "analyze_suspicious_ips":
        window_sec = _safe_int_arg(args.get("window_sec"), 900, 60, 7 * 86400)
        limit = _safe_int_arg(args.get("limit"), 30, 1, 200)
        flow_limit = _safe_int_arg(args.get("flow_limit"), 150000, 1000, 500000)
        include_intel = str(args.get("include_intel") or "").strip().lower() in {"1", "true", "yes"}
        intel_max = _safe_int_arg(args.get("intel_max"), 5, 0, 20)
        result = build_suspicious_ips_catalog(
            window_sec=window_sec,
            limit=limit,
            flow_limit=flow_limit,
            include_intel=include_intel,
            intel_max=intel_max,
        )
        return {"ok": True, "result": result}
    if tool == "validate_zone_integrity":
        window_sec = _safe_int_arg(args.get("window_sec"), 1800, 60, 7 * 86400)
        flow_limit = _safe_int_arg(args.get("flow_limit"), 150000, 1000, 500000)
        min_ip_hits = _safe_int_arg(args.get("min_ip_hits"), 20, 1, 100000)
        result = build_zone_integrity_report(window_sec=window_sec, flow_limit=flow_limit, min_ip_hits=min_ip_hits)
        autopublish = str(args.get("autopublish_findings") or "").strip().lower() in {"1", "true", "yes"}
        if autopublish and str(result.get("status")) in {"critical", "warning"}:
            result["autopublish"] = publish_zone_integrity_findings(
                result,
                author=str(args.get("author") or "ZoneGuard Agent"),
                max_items=_safe_int_arg(args.get("max_publish"), 3, 1, 20),
            )
        return {"ok": True, "result": result}
    if tool == "get_agent_state":
        return {"ok": True, "result": agent_ops_engine.get_state()}
    if tool == "get_agent_findings":
        limit = _safe_int_arg(args.get("limit"), 50, 1, 500)
        return {"ok": True, "result": agent_ops_engine.list_findings(limit=limit)}
    if tool == "set_agent_presence":
        presence = args.get("presence") if isinstance(args.get("presence"), dict) else args
        return {"ok": True, "result": agent_ops_engine.set_presence(presence)}
    if tool == "set_ui_state":
        action = args.get("action") if isinstance(args.get("action"), dict) else args
        return {"ok": True, "result": agent_ops_engine.set_ui_action(action)}
    if tool == "publish_agent_finding":
        finding = args.get("finding") if isinstance(args.get("finding"), dict) else args
        author = str(args.get("author") or "agent")
        return {"ok": True, "result": agent_ops_engine.add_finding(finding, author=author)}
    if tool == "clear_agent_findings":
        return {"ok": True, "result": {"cleared": agent_ops_engine.clear_findings()}}
    if tool == "get_app_settings":
        return {"ok": True, "result": app_settings_engine.get_public()}
    if tool == "update_app_settings":
        settings = args.get("settings") if isinstance(args.get("settings"), dict) else args
        return {"ok": True, "result": app_settings_engine.update_settings(settings, persist=True)}
    if tool == "get_alert_rules":
        return {"ok": True, "result": alert_engine.as_dict()}
    if tool == "update_alert_rules":
        cfg = args.get("rules") if isinstance(args.get("rules"), dict) else args
        safe_cfg = {
            "window_sec": max(1, int(cfg.get("window_sec", alert_engine.window_sec))),
            "scan_min_unique_ports": max(1, int(cfg.get("scan_min_unique_ports", alert_engine.min_unique_ports))),
            "scan_min_unique_dsts": max(1, int(cfg.get("scan_min_unique_dsts", alert_engine.min_unique_dsts))),
            "exfil_min_bytes": max(1, int(cfg.get("exfil_min_bytes", alert_engine.exfil_min_bytes))),
            "cooldown_sec": max(1, int(cfg.get("cooldown_sec", alert_engine.cooldown_sec))),
        }
        with open(alert_engine.rules_file, "w", encoding="utf-8") as f:
            json.dump(safe_cfg, f, indent=2)
        alert_engine.load_rules_file(force=True)
        return {"ok": True, "result": alert_engine.as_dict()}

    return {"ok": False, "error": "unknown_tool"}


register_mcp_blueprint(
    app,
    mcp_gateway=mcp_gateway,
    safe_int_arg=_safe_int_arg,
    build_manifest=build_mcp_autodiscovery_manifest,
    invoke_tool=_mcp_invoke_tool,
    logger=LOGGER,
)


@app.route("/")
def index():
    return render_template("index.html")


if __name__ == "__main__":
    start_runtime(
        storage=storage,
        trace_path_engine=trace_path_engine,
        webhook_engine=webhook_engine,
        logger=LOGGER,
        web_host=WEB_HOST,
        web_port=WEB_PORT,
        netflow_port=PUERTO_NETFLOW,
        calculate_pps=calculate_pps,
        collect_netflow=netflow_v9_collector,
    )
    run_web(socketio, app, WEB_HOST, WEB_PORT)



