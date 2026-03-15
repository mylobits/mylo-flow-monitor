from dataclasses import dataclass

from mylo_app.engines.agent_ops_engine import AgentOpsEngine
from mylo_app.engines.alert_engine import AlertEngine
from mylo_app.engines.app_settings_engine import AppSettingsEngine
from mylo_app.engines.host_profiler_engine import HostProfilerEngine
from mylo_app.engines.mcp_gateway_engine import McpGatewayEngine
from mylo_app.engines.threat_intel_engine import ThreatIntelEngine
from mylo_app.engines.trace_path_engine import TracePathEngine
from mylo_app.engines.webhook_engine import WebhookEngine
from mylo_app.services.geoip_service import GeoIPService
from mylo_app.services.ingestion import NetflowIngestionService


@dataclass(frozen=True)
class RuntimeConfig:
    app_settings_file: str
    local_cidrs_raw: str
    default_local_cidrs: str
    default_host_profiler_ports: list[int]
    alert_window_sec: int
    alert_scan_min_unique_ports: int
    alert_scan_min_unique_dsts: int
    alert_exfil_min_bytes: int
    alert_cooldown_sec: int
    alert_rules_file: str
    alert_setup_file: str
    alert_rules_reload_sec: int
    threat_intel_config_file: str
    webhook_config_file: str
    mcp_config_file: str
    agent_state_file: str
    geoip_path: str
    local_lat: float
    local_lon: float
    template_ttl_sec: int
    recvfrom_size: int
    socket_rcvbuf: int
    netflow_port: int


def build_runtime_components(*, socketio, storage, logger, cfg: RuntimeConfig) -> dict:
    app_settings_engine = AppSettingsEngine(
        config_file=cfg.app_settings_file,
        local_cidrs_raw=cfg.local_cidrs_raw,
        default_local_cidrs=cfg.default_local_cidrs,
        default_host_profiler_ports=cfg.default_host_profiler_ports,
        logger=logger,
    )

    alert_engine = AlertEngine(
        window_sec=cfg.alert_window_sec,
        scan_min_unique_ports=cfg.alert_scan_min_unique_ports,
        scan_min_unique_dsts=cfg.alert_scan_min_unique_dsts,
        exfil_min_bytes=cfg.alert_exfil_min_bytes,
        cooldown_sec=cfg.alert_cooldown_sec,
        rules_file=cfg.alert_rules_file,
        setup_file=cfg.alert_setup_file,
        rules_reload_sec=cfg.alert_rules_reload_sec,
        logger=logger,
    )

    threat_intel_engine = ThreatIntelEngine(
        config_file=cfg.threat_intel_config_file,
        app_settings_engine=app_settings_engine,
        logger=logger,
    )

    host_profiler_engine = HostProfilerEngine(
        app_settings_engine=app_settings_engine,
        logger=logger,
        default_ports=cfg.default_host_profiler_ports,
    )

    trace_path_engine = TracePathEngine(app_settings_engine=app_settings_engine, logger=logger)
    webhook_engine = WebhookEngine(config_file=cfg.webhook_config_file, logger=logger)
    agent_ops_engine = AgentOpsEngine(state_file=cfg.agent_state_file, socketio=socketio, logger=logger)
    mcp_gateway = McpGatewayEngine(config_file=cfg.mcp_config_file, logger=logger)

    geoip_service = GeoIPService(
        geoip_path=cfg.geoip_path,
        local_lat=cfg.local_lat,
        local_lon=cfg.local_lon,
        app_settings_engine=app_settings_engine,
        logger=logger,
    )

    ingestion_service = NetflowIngestionService(
        socketio=socketio,
        storage=storage,
        alert_engine=alert_engine,
        webhook_engine=webhook_engine,
        trace_path_engine=trace_path_engine,
        geo_lookup=geoip_service.lookup,
        logger=logger,
        parser_ttl_sec=cfg.template_ttl_sec,
        recvfrom_size=cfg.recvfrom_size,
        socket_rcvbuf=cfg.socket_rcvbuf,
        udp_port=cfg.netflow_port,
    )

    return {
        "app_settings_engine": app_settings_engine,
        "alert_engine": alert_engine,
        "threat_intel_engine": threat_intel_engine,
        "host_profiler_engine": host_profiler_engine,
        "trace_path_engine": trace_path_engine,
        "webhook_engine": webhook_engine,
        "agent_ops_engine": agent_ops_engine,
        "mcp_gateway": mcp_gateway,
        "geoip_service": geoip_service,
        "ingestion_service": ingestion_service,
    }
