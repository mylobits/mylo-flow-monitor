#!/usr/bin/env python3
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:5000"


def call(path, method="GET", body=None, headers=None):
    data = None
    req_headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, raw


def as_json(raw, path):
    try:
        return json.loads(raw)
    except Exception as exc:
        raise RuntimeError(f"{path} non_json_response: {exc}")


def ensure_dict_has(obj, path, keys):
    if not isinstance(obj, dict):
        raise RuntimeError(f"{path} expected dict")
    miss = [k for k in keys if k not in obj]
    if miss:
        raise RuntimeError(f"{path} missing keys {miss}")


def ensure_status(path, status, expected):
    if status not in expected:
        raise RuntimeError(f"{path} unexpected_status={status} expected={sorted(expected)}")


def main():
    cases = [
        ("GET", "/api/timeline", None, {200}),
        ("GET", "/api/flows?after_id=0&limit=10", None, {200}),
        ("GET", "/api/flows/range?start_unix=1&end_unix=2&limit=10", None, {200}),
        ("GET", "/api/analytics/summary?window_sec=300&limit=10", None, {200}),
        ("GET", "/api/analytics/conversations?window_sec=300&limit=10", None, {200}),
        ("GET", "/api/analytics/anomalies?window_sec=300&baseline_windows=6&limit=10", None, {200}),
        ("GET", "/api/analytics/suspicious?window_sec=900&limit=20&flow_limit=10000&include_intel=0", None, {200}),
        ("GET", "/api/analytics/zone-integrity?window_sec=1800&flow_limit=10000&min_ip_hits=5", None, {200}),
        ("GET", "/api/analytics/export?window_sec=300&limit=10&format=json", None, {200}),
        ("GET", "/api/alerts?limit=10", None, {200}),
        ("GET", "/api/alerts/rules", None, {200}),
        ("GET", "/api/alerts/setup", None, {200}),
        ("GET", "/api/alerts/rule-stats?window_sec=3600&limit=10", None, {200}),
        ("POST", "/api/alerts/backtest", {"start_unix": 1, "end_unix": 2, "limit": 1000, "max_alerts": 100}, {200}),
        ("GET", "/api/integrations/webhook", None, {200}),
        ("GET", "/api/app-settings", None, {200}),
        ("GET", "/api/agent/state", None, {200}),
        ("GET", "/api/agent/findings?limit=10", None, {200}),
        ("GET", "/api/mcp/autodiscovery", None, {401}),
        ("GET", "/api/mcp/capabilities", None, {401}),
        ("POST", "/api/mcp/invoke", {"tool": "get_agent_state", "args": {}}, {401}),
        ("GET", "/api/mcp/audit", None, {401}),
        ("GET", "/api/mcp/config", None, {401}),
    ]

    for method, path, body, ok_status in cases:
        status, raw = call(path, method=method, body=body)
        ensure_status(path, status, ok_status)
        obj = as_json(raw, path)
        if path == "/api/timeline":
            ensure_dict_has(obj, path, ["min", "max"])
        elif path.startswith("/api/flows") and "range" not in path:
            if not isinstance(obj, list):
                raise RuntimeError(f"{path} expected list")
        elif path.startswith("/api/flows/range"):
            if not isinstance(obj, list):
                raise RuntimeError(f"{path} expected list")
        elif path.startswith("/api/analytics/summary"):
            ensure_dict_has(obj, path, ["top_sources", "top_destinations", "top_ports", "top_countries", "top_conversations"])
        elif path.startswith("/api/analytics/suspicious"):
            ensure_dict_has(obj, path, ["items", "rows_analyzed"])
        elif path.startswith("/api/analytics/zone-integrity"):
            ensure_dict_has(obj, path, ["status", "issues", "suggestions"])
        elif path == "/api/alerts/rules":
            ensure_dict_has(obj, path, ["window_sec", "scan_min_unique_ports", "scan_min_unique_dsts", "exfil_min_bytes", "cooldown_sec"])
        elif path == "/api/alerts/setup":
            ensure_dict_has(obj, path, ["quick", "advanced_rules"])
        elif path == "/api/alerts/backtest":
            ensure_dict_has(obj, path, ["ok", "flows_evaluated", "alerts_emitted"])
        elif path == "/api/integrations/webhook":
            ensure_dict_has(obj, path, ["enabled", "url", "auth_header", "timeout_sec"])
        elif path == "/api/app-settings":
            if "ok" in obj and "result" in obj:
                pass
            else:
                ensure_dict_has(obj, path, ["local_cidrs", "host_profiler", "wan_path"])
        elif path == "/api/agent/state":
            ensure_dict_has(obj, path, ["ok", "state"])
        elif path.startswith("/api/agent/findings"):
            ensure_dict_has(obj, path, ["ok", "items"])
        elif path == "/api/mcp/autodiscovery":
            ensure_dict_has(obj, path, ["ok", "error", "manifest"])
        elif path.startswith("/api/mcp/"):
            ensure_dict_has(obj, path, ["ok", "error"])

        print(f"{method} {path} -> {status}")

    print("Endpoint matrix checks passed.")


if __name__ == "__main__":
    main()
