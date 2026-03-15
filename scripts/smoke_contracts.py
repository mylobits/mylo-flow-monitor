#!/usr/bin/env python3
import json
import sys
import urllib.request


BASE = "http://127.0.0.1:5000"


def fetch_json(path: str):
    url = BASE + path
    with urllib.request.urlopen(url, timeout=12) as resp:
        body = resp.read().decode("utf-8")
        if resp.status != 200:
            raise RuntimeError(f"{path} status={resp.status}")
        return json.loads(body)


def ensure_dict_keys(obj, path, required):
    if not isinstance(obj, dict):
        raise RuntimeError(f"{path} expected dict")
    missing = [k for k in required if k not in obj]
    if missing:
        raise RuntimeError(f"{path} missing keys={missing}")


def main():
    checks = []

    timeline = fetch_json("/api/timeline")
    ensure_dict_keys(timeline, "/api/timeline", ["min", "max"])
    checks.append("/api/timeline")

    flows = fetch_json("/api/flows?after_id=0&limit=10")
    if not isinstance(flows, list):
        raise RuntimeError("/api/flows expected list")
    checks.append("/api/flows")

    summary = fetch_json("/api/analytics/summary?window_sec=300&limit=10")
    ensure_dict_keys(
        summary,
        "/api/analytics/summary",
        [
            "window_sec",
            "top_sources",
            "top_destinations",
            "top_ports",
            "top_countries",
            "top_conversations",
            "tcp_flags",
            "scan_candidates",
            "host_anomalies",
        ],
    )
    checks.append("/api/analytics/summary")

    alert_rules = fetch_json("/api/alerts/rules")
    ensure_dict_keys(
        alert_rules,
        "/api/alerts/rules",
        ["window_sec", "scan_min_unique_ports", "scan_min_unique_dsts", "exfil_min_bytes", "cooldown_sec"],
    )
    checks.append("/api/alerts/rules")

    alert_setup = fetch_json("/api/alerts/setup")
    ensure_dict_keys(alert_setup, "/api/alerts/setup", ["quick", "advanced_rules"])
    checks.append("/api/alerts/setup")

    webhook = fetch_json("/api/integrations/webhook")
    ensure_dict_keys(webhook, "/api/integrations/webhook", ["enabled", "url", "auth_header", "timeout_sec"])
    checks.append("/api/integrations/webhook")

    app_settings = fetch_json("/api/app-settings")
    # Backward/forward compatible: some builds return {"ok":true,"result":{...}}
    # and others return the settings payload directly.
    if "ok" in app_settings and "result" in app_settings:
        if not isinstance(app_settings.get("result"), dict):
            raise RuntimeError("/api/app-settings result must be object")
    else:
        ensure_dict_keys(app_settings, "/api/app-settings", ["local_cidrs", "host_profiler", "wan_path"])
    checks.append("/api/app-settings")

    ti_cfg = fetch_json("/api/threat-intel/config")
    ensure_dict_keys(ti_cfg, "/api/threat-intel/config", ["enabled", "provider_shodan", "provider_abuseipdb", "provider_otx"])
    checks.append("/api/threat-intel/config")

    agent_state = fetch_json("/api/agent/state")
    ensure_dict_keys(agent_state, "/api/agent/state", ["ok", "state"])
    checks.append("/api/agent/state")

    print("Contract smoke checks passed:")
    for c in checks:
        print(" -", c)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"contract_smoke_failed: {exc}")
        sys.exit(1)
