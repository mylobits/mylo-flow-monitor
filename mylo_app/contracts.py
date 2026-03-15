CRITICAL_FLOW_FIELDS = [
    "src_ip",
    "dst_ip",
    "protocol",
    "src_port",
    "dst_port",
    "in_bytes",
    "in_pkts",
    "unix_secs",
    "src_lat",
    "src_lon",
    "dst_lat",
    "dst_lon",
    "src_country",
    "dst_country",
]

CRITICAL_ENDPOINTS = [
    "/api/timeline",
    "/api/flows?after_id=0&limit=10",
    "/api/analytics/summary?window_sec=300&limit=10",
]
