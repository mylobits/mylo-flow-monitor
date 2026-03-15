import time
from collections import defaultdict


def build_suspicious_ips_catalog(
    *,
    storage,
    alert_engine,
    app_settings_engine,
    threat_intel_engine,
    window_sec: int = 900,
    limit: int = 30,
    flow_limit: int = 150000,
    include_intel: bool = False,
    intel_max: int = 5,
) -> dict:
    now_ts = int(time.time())
    start_ts = max(1, now_ts - int(window_sec))
    rows = storage.fetch_flows_range_with_limit(start_ts, now_ts, limit=flow_limit)

    by_src = {}
    for row in rows:
        src = str(row.get("src_ip") or "").strip()
        dst = str(row.get("dst_ip") or "").strip()
        if not src or not dst:
            continue

        item = by_src.get(src)
        if not item:
            item = {
                "ip": src,
                "zone": "LAN" if app_settings_engine.is_local_ip(src) else "EXTERNAL",
                "flows": 0,
                "bytes": 0,
                "pkts": 0,
                "unique_dsts": set(),
                "unique_ports": set(),
                "ext_dsts": 0,
                "local_dsts": 0,
                "proto_counts": defaultdict(int),
                "syn_like": 0,
                "scan_like_ports": 0,
            }
            by_src[src] = item

        item["flows"] += 1
        item["bytes"] += int(row.get("in_bytes") or 0)
        item["pkts"] += int(row.get("in_pkts") or 0)
        item["unique_dsts"].add(dst)
        dport = row.get("dst_port")
        if isinstance(dport, int):
            item["unique_ports"].add(dport)
            if dport in {22, 23, 80, 443, 445, 3389, 8080, 8443}:
                item["scan_like_ports"] += 1

        proto = str(row.get("protocol") or "").upper()
        if proto:
            item["proto_counts"][proto] += 1

        flags = int(row.get("tcp_flags") or 0)
        if flags in {2, 18}:
            item["syn_like"] += 1

        if app_settings_engine.is_local_ip(dst):
            item["local_dsts"] += 1
        else:
            item["ext_dsts"] += 1

    out = []
    for src, item in by_src.items():
        unique_dsts = len(item["unique_dsts"])
        unique_ports = len(item["unique_ports"])
        flows = int(item["flows"])
        bytes_total = int(item["bytes"])
        ext_ratio = (item["ext_dsts"] / flows) if flows else 0.0
        syn_ratio = (item["syn_like"] / flows) if flows else 0.0

        score = 0.0
        reasons = []
        if unique_ports >= 40:
            score += 28
            reasons.append(f"high_port_sweep:{unique_ports}")
        elif unique_ports >= 20:
            score += 18
            reasons.append(f"port_sweep:{unique_ports}")

        if unique_dsts >= 50:
            score += 28
            reasons.append(f"high_dst_fanout:{unique_dsts}")
        elif unique_dsts >= 20:
            score += 16
            reasons.append(f"dst_fanout:{unique_dsts}")

        if syn_ratio >= 0.55 and flows >= 20:
            score += 12
            reasons.append(f"syn_ratio:{syn_ratio:.2f}")

        if ext_ratio >= 0.8 and item["zone"] == "LAN":
            score += 10
            reasons.append(f"external_ratio:{ext_ratio:.2f}")

        if bytes_total >= max(10_000_000, int(alert_engine.exfil_min_bytes * 0.5)):
            score += 15
            reasons.append(f"high_bytes:{bytes_total}")

        if flows >= 300:
            score += 10
            reasons.append(f"high_flow_rate:{flows}")

        if item["scan_like_ports"] >= max(20, flows // 3):
            score += 7
            reasons.append("sensitive_ports_focus")

        if item["zone"] == "EXTERNAL" and unique_dsts >= 10:
            score += 6
            reasons.append("external_src_multi_target")

        if score >= 60:
            level = "high"
        elif score >= 35:
            level = "medium"
        else:
            level = "low"

        out.append(
            {
                "ip": src,
                "zone": item["zone"],
                "score": round(score, 2),
                "severity": level,
                "flows": flows,
                "bytes": bytes_total,
                "pkts": int(item["pkts"]),
                "unique_dsts": unique_dsts,
                "unique_ports": unique_ports,
                "external_ratio": round(ext_ratio, 3),
                "syn_ratio": round(syn_ratio, 3),
                "top_protocol": max(item["proto_counts"].items(), key=lambda kv: kv[1])[0] if item["proto_counts"] else "",
                "reasons": reasons,
            }
        )

    out.sort(key=lambda x: (x["score"], x["flows"], x["bytes"]), reverse=True)
    out = out[: max(1, min(int(limit), 200))]

    intel_applied = 0
    if include_intel:
        max_intel = max(0, min(int(intel_max), 20))
        for item in out:
            if intel_applied >= max_intel:
                break
            ip = str(item.get("ip") or "")
            if not ip or app_settings_engine.is_local_ip(ip):
                continue
            intel = threat_intel_engine.lookup_ip(ip, force_refresh=False)
            if intel.get("ok"):
                item["intel"] = {
                    "risk_level": intel.get("best_risk_level"),
                    "risk_score": intel.get("best_risk_score"),
                    "recommendation": intel.get("recommendation"),
                }
                boost = int(intel.get("best_risk_score") or 0) / 10.0
                item["score"] = round(float(item["score"]) + boost, 2)
                if item["score"] >= 70:
                    item["severity"] = "high"
                elif item["score"] >= 40:
                    item["severity"] = "medium"
                intel_applied += 1

    out.sort(key=lambda x: (x["score"], x["flows"], x["bytes"]), reverse=True)
    return {
        "window_sec": int(window_sec),
        "start_unix": start_ts,
        "end_unix": now_ts,
        "rows_analyzed": len(rows),
        "items": out,
    }
