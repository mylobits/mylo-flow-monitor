import time


def build_analytics_payload(storage, alert_engine, window_sec: int, limit: int, protocol: str | None = None) -> dict:
    return {
        "window_sec": window_sec,
        "protocol": (protocol or "ALL"),
        "top_sources": storage.get_top_sources(window_sec, limit),
        "top_destinations": storage.get_top_destinations(window_sec, limit),
        "top_ports": storage.get_top_ports(window_sec, limit),
        "top_countries": storage.get_top_countries(window_sec, limit),
        "top_conversations": storage.get_top_conversations(window_sec, limit, protocol=protocol),
        "tcp_flags": storage.get_tcp_flags_breakdown(window_sec),
        "scan_candidates": storage.get_scan_candidates(
            window_sec=window_sec,
            limit=limit,
            min_unique_ports=alert_engine.min_unique_ports,
            min_unique_dsts=alert_engine.min_unique_dsts,
        ),
        "host_anomalies": storage.get_host_anomalies(window_sec=window_sec, baseline_windows=6, limit=limit),
    }
