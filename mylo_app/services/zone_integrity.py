import ipaddress
import time
from collections import defaultdict


def build_zone_integrity_report(
    *,
    storage,
    app_settings_engine,
    window_sec: int = 1800,
    flow_limit: int = 150000,
    min_ip_hits: int = 20,
) -> dict:
    now_ts = int(time.time())
    start_ts = max(1, now_ts - int(window_sec))
    rows = storage.fetch_flows_range_with_limit(start_ts, now_ts, limit=flow_limit)

    settings = app_settings_engine.get_public()
    local_cidrs = settings.get("local_cidrs") if isinstance(settings.get("local_cidrs"), list) else []
    gateway_hints = settings.get("gateway_hints") if isinstance(settings.get("gateway_hints"), list) else []
    overrides = settings.get("node_role_overrides") if isinstance(settings.get("node_role_overrides"), dict) else {}

    has_local_cfg = bool(local_cidrs)
    ip_hits = defaultdict(int)
    ip_bytes = defaultdict(int)
    observed_private_not_local = defaultdict(int)
    observed_private_not_local_bytes = defaultdict(int)
    observed_private_not_local_peers = defaultdict(set)
    override_conflicts = []
    issues = []
    suggestions = {
        "local_cidrs": [],
        "gateway_hints": [],
        "node_role_overrides": {},
    }

    private_nets = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    )

    def _is_private(ip_s: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if ip_obj.version != 4:
                return False
            return any(ip_obj in n for n in private_nets)
        except ValueError:
            return False

    def _cidr24(ip_s: str) -> str:
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if ip_obj.version != 4:
                return ""
            octs = str(ip_obj).split(".")
            return f"{octs[0]}.{octs[1]}.{octs[2]}.0/24"
        except ValueError:
            return ""

    for r in rows:
        src = str(r.get("src_ip") or "").strip()
        dst = str(r.get("dst_ip") or "").strip()
        b = int(r.get("in_bytes") or 0)
        for ip, peer in ((src, dst), (dst, src)):
            if not ip:
                continue
            ip_hits[ip] += 1
            ip_bytes[ip] += b
            is_local = app_settings_engine.is_local_ip(ip)
            is_private = _is_private(ip)
            if has_local_cfg and is_private and not is_local:
                observed_private_not_local[ip] += 1
                observed_private_not_local_bytes[ip] += b
                if peer:
                    observed_private_not_local_peers[ip].add(peer)

    missing_local_candidates = []
    for ip, hits in observed_private_not_local.items():
        if hits < int(min_ip_hits):
            continue
        missing_local_candidates.append(
            {
                "ip": ip,
                "hits": hits,
                "bytes": observed_private_not_local_bytes.get(ip, 0),
                "unique_peers": len(observed_private_not_local_peers.get(ip, set())),
                "proposed_cidr": _cidr24(ip),
            }
        )
    missing_local_candidates.sort(key=lambda x: (x["hits"], x["bytes"]), reverse=True)
    if missing_local_candidates:
        issues.append(
            {
                "id": "private_ips_outside_local_cidrs",
                "severity": "high",
                "title": "Private IPs observed outside configured local CIDRs",
                "summary": "IPs with private ranges are active but not classified as LAN by current local_cidrs.",
                "count": len(missing_local_candidates),
                "examples": missing_local_candidates[:10],
            }
        )
        for c in missing_local_candidates[:20]:
            cidr = c.get("proposed_cidr")
            if cidr and cidr not in suggestions["local_cidrs"]:
                suggestions["local_cidrs"].append(cidr)

    bad_hints = []
    for h in gateway_hints:
        if not isinstance(h, dict):
            continue
        cidr = str(h.get("cidr") or "").strip()
        gw = str(h.get("gateway") or "").strip()
        if not cidr or not gw:
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            gw_ip = ipaddress.ip_address(gw)
            if gw_ip.version != net.version:
                bad_hints.append({"cidr": cidr, "gateway": gw, "reason": "ip_version_mismatch"})
                continue
            if gw_ip not in net:
                bad_hints.append({"cidr": cidr, "gateway": gw, "reason": "gateway_not_in_cidr"})
        except ValueError:
            bad_hints.append({"cidr": cidr, "gateway": gw, "reason": "invalid_format"})
    if bad_hints:
        issues.append(
            {
                "id": "invalid_gateway_hints",
                "severity": "medium",
                "title": "Gateway hints contain inconsistent mappings",
                "summary": "Some gateway_hints are invalid or gateway IP is outside declared CIDR.",
                "count": len(bad_hints),
                "examples": bad_hints[:10],
            }
        )

    for ip, role in overrides.items():
        role_s = str(role or "").strip()
        if role_s == "source" and not app_settings_engine.is_local_ip(str(ip)):
            override_conflicts.append({"ip": ip, "role": role_s, "reason": "source_but_not_local"})
            suggestions["node_role_overrides"][str(ip)] = "service"
        elif role_s == "service" and app_settings_engine.is_local_ip(str(ip)):
            if ip_hits.get(str(ip), 0) >= int(min_ip_hits):
                override_conflicts.append({"ip": ip, "role": role_s, "reason": "service_but_local"})
                suggestions["node_role_overrides"][str(ip)] = "source"
    if override_conflicts:
        issues.append(
            {
                "id": "override_zone_conflicts",
                "severity": "medium",
                "title": "Node role overrides conflict with LAN/Internet zoning",
                "summary": "Some overrides force roles inconsistent with current local CIDR classification.",
                "count": len(override_conflicts),
                "examples": override_conflicts[:20],
            }
        )

    severity_rank = {"high": 3, "medium": 2, "low": 1}
    issues.sort(key=lambda x: severity_rank.get(str(x.get("severity")), 0), reverse=True)

    return {
        "window_sec": int(window_sec),
        "start_unix": start_ts,
        "end_unix": now_ts,
        "rows_analyzed": len(rows),
        "settings_snapshot": {
            "local_cidrs_count": len(local_cidrs),
            "gateway_hints_count": len(gateway_hints),
            "node_role_overrides_count": len(overrides),
        },
        "issues": issues,
        "suggestions": suggestions,
        "status": "ok" if not issues else ("warning" if all(i.get("severity") != "high" for i in issues) else "critical"),
    }
