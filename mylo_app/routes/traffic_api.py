import csv
import io
import time
from datetime import datetime

from flask import Blueprint, Response, jsonify, request


def create_traffic_blueprint(
    *,
    storage,
    safe_int_arg,
    analytics_default_window_sec,
    analytics_default_limit,
    build_analytics_payload,
    build_suspicious_ips_catalog,
    build_zone_integrity_report,
    publish_zone_integrity_findings,
    ingestion_service,
):
    bp = Blueprint("traffic_api", __name__)

    @bp.get("/api/flows")
    def api_flows():
        after_id = safe_int_arg(request.args.get("after_id"), 0, 0, 2_000_000_000)
        limit = safe_int_arg(request.args.get("limit"), 500, 1, 5000)
        rows = storage.fetch_after_id(after_id, limit)
        return jsonify(rows)

    @bp.get("/api/timeline")
    def api_timeline():
        return jsonify(storage.get_min_max_unix())

    @bp.get("/api/flows/range")
    def api_flows_range():
        start_unix = safe_int_arg(request.args.get("start_unix"), 0, 0, 4_000_000_000)
        end_unix = safe_int_arg(request.args.get("end_unix"), 0, 0, 4_000_000_000)
        limit = safe_int_arg(request.args.get("limit"), 5000, 1, 20000)
        rows = storage.fetch_range_unix(start_unix, end_unix, limit)
        return jsonify(rows)

    @bp.get("/api/analytics/summary")
    def api_analytics_summary():
        window_sec = safe_int_arg(request.args.get("window_sec"), analytics_default_window_sec, 10, 86400)
        limit = safe_int_arg(request.args.get("limit"), analytics_default_limit, 1, 100)
        protocol = (request.args.get("protocol") or "").strip().upper()
        return jsonify(build_analytics_payload(window_sec, limit, protocol=protocol))

    @bp.get("/api/analytics/conversations")
    def api_analytics_conversations():
        window_sec = safe_int_arg(request.args.get("window_sec"), analytics_default_window_sec, 10, 86400)
        limit = safe_int_arg(request.args.get("limit"), analytics_default_limit, 1, 200)
        protocol = (request.args.get("protocol") or "").strip().upper()
        return jsonify(storage.get_top_conversations(window_sec, limit, protocol=protocol))

    @bp.get("/api/analytics/anomalies")
    def api_analytics_anomalies():
        window_sec = safe_int_arg(request.args.get("window_sec"), analytics_default_window_sec, 10, 86400)
        limit = safe_int_arg(request.args.get("limit"), analytics_default_limit, 1, 100)
        baseline_windows = safe_int_arg(request.args.get("baseline_windows"), 6, 1, 96)
        min_current_bytes = safe_int_arg(request.args.get("min_current_bytes"), 100_000, 1, 10_000_000_000)
        return jsonify(
            storage.get_host_anomalies(
                window_sec=window_sec,
                baseline_windows=baseline_windows,
                limit=limit,
                min_current_bytes=min_current_bytes,
            )
        )

    @bp.get("/api/analytics/suspicious")
    def api_analytics_suspicious():
        window_sec = safe_int_arg(request.args.get("window_sec"), 900, 60, 7 * 86400)
        limit = safe_int_arg(request.args.get("limit"), 30, 1, 200)
        flow_limit = safe_int_arg(request.args.get("flow_limit"), 150000, 1000, 500000)
        include_intel = str(request.args.get("include_intel") or "").strip().lower() in {"1", "true", "yes"}
        intel_max = safe_int_arg(request.args.get("intel_max"), 5, 0, 20)
        return jsonify(
            build_suspicious_ips_catalog(
                window_sec=window_sec,
                limit=limit,
                flow_limit=flow_limit,
                include_intel=include_intel,
                intel_max=intel_max,
            )
        )

    @bp.get("/api/analytics/zone-integrity")
    def api_analytics_zone_integrity():
        window_sec = safe_int_arg(request.args.get("window_sec"), 1800, 60, 7 * 86400)
        flow_limit = safe_int_arg(request.args.get("flow_limit"), 150000, 1000, 500000)
        min_ip_hits = safe_int_arg(request.args.get("min_ip_hits"), 20, 1, 100000)
        result = build_zone_integrity_report(window_sec=window_sec, flow_limit=flow_limit, min_ip_hits=min_ip_hits)
        autopublish = str(request.args.get("autopublish_findings") or "").strip().lower() in {"1", "true", "yes"}
        if autopublish and str(result.get("status")) in {"critical", "warning"}:
            result["autopublish"] = publish_zone_integrity_findings(
                result,
                author=str(request.args.get("author") or "ZoneGuard Agent"),
                max_items=safe_int_arg(request.args.get("max_publish"), 3, 1, 20),
            )
        return jsonify(result)

    @bp.get("/api/analytics/export")
    def api_analytics_export():
        window_sec = safe_int_arg(request.args.get("window_sec"), analytics_default_window_sec, 10, 86400)
        limit = safe_int_arg(request.args.get("limit"), analytics_default_limit, 1, 100)
        fmt = (request.args.get("format") or "json").strip().lower()
        protocol = (request.args.get("protocol") or "").strip().upper()

        payload = build_analytics_payload(window_sec, limit, protocol=protocol)
        if fmt != "csv":
            return jsonify(payload)

        out = io.StringIO()
        writer = csv.writer(out)

        writer.writerow(["section", "k1", "k2", "k3", "k4", "metric1", "metric2", "metric3"])

        for row in payload["top_sources"]:
            writer.writerow(["top_sources", row.get("src_ip"), "", "", "", row.get("flows"), row.get("bytes"), row.get("pkts")])
        for row in payload["top_destinations"]:
            writer.writerow(["top_destinations", row.get("dst_ip"), "", "", "", row.get("flows"), row.get("bytes"), row.get("pkts")])
        for row in payload["top_ports"]:
            writer.writerow(["top_ports", row.get("dst_port"), "", "", "", row.get("flows"), row.get("bytes"), ""])
        for row in payload["top_countries"]:
            writer.writerow(["top_countries", row.get("country"), "", "", "", row.get("flows"), row.get("bytes"), ""])
        for row in payload["top_conversations"]:
            writer.writerow(
                [
                    "top_conversations",
                    row.get("src_ip"),
                    row.get("src_port"),
                    row.get("dst_ip"),
                    row.get("dst_port"),
                    row.get("flows"),
                    row.get("bytes"),
                    row.get("pkts"),
                ]
            )
        for row in payload["scan_candidates"]:
            writer.writerow(
                [
                    "scan_candidates",
                    row.get("src_ip"),
                    "",
                    "",
                    "",
                    row.get("unique_ports"),
                    row.get("unique_dsts"),
                    row.get("flows"),
                ]
            )
        for row in payload["host_anomalies"]:
            writer.writerow(
                [
                    "host_anomalies",
                    row.get("src_ip"),
                    "",
                    "",
                    "",
                    row.get("current_bytes"),
                    row.get("baseline_avg_bytes"),
                    row.get("anomaly_score"),
                ]
            )

        flags = payload.get("tcp_flags", {})
        for k, v in flags.items():
            writer.writerow(["tcp_flags", k, "", "", "", v, "", ""])

        filename = f"analytics_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(
            out.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )

    @bp.get("/api/debug/netflow/recent")
    def api_debug_netflow_recent():
        limit = safe_int_arg(request.args.get("limit"), 20, 1, 200)
        rows = ingestion_service.get_recent_decoded_debug(limit=limit)
        return jsonify(
            {
                "ok": True,
                "count": len(rows),
                "records": rows,
            }
        )

    @bp.get("/api/debug/netflow/interfaces")
    def api_debug_netflow_interfaces():
        return jsonify(
            {
                "ok": True,
                "interface_names": ingestion_service.get_interface_name_map(),
            }
        )

    @bp.get("/api/topology/node-overrides")
    def api_topology_node_overrides():
        limit = safe_int_arg(request.args.get("limit"), 5000, 1, 10000)
        return jsonify({"ok": True, "items": storage.list_node_overrides(limit=limit)})

    @bp.post("/api/topology/node-overrides")
    def api_topology_node_overrides_upsert():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        result = storage.upsert_node_override(body)
        if not result.get("ok"):
            return jsonify(result), 400
        return jsonify(result)

    @bp.delete("/api/topology/node-overrides")
    def api_topology_node_overrides_delete():
        key = (request.args.get("key") or "").strip()
        if not key:
            body = request.get_json(silent=True, force=True) or {}
            if isinstance(body, dict):
                key = str(body.get("key") or "").strip()
        if not key:
            return jsonify({"ok": False, "error": "missing_key"}), 400
        deleted = storage.delete_node_override(key)
        return jsonify({"ok": True, "deleted": bool(deleted), "key": key})

    @bp.get("/api/topology/node-overrides/export")
    def api_topology_node_overrides_export():
        limit = safe_int_arg(request.args.get("limit"), 10000, 1, 50000)
        items = storage.list_node_overrides(limit=limit)
        return jsonify(
            {
                "ok": True,
                "version": 1,
                "exported_at_unix": int(time.time()),
                "count": len(items),
                "items": items,
            }
        )

    @bp.post("/api/topology/node-overrides/import")
    def api_topology_node_overrides_import():
        body = request.get_json(silent=True, force=True) or {}
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "invalid_json"}), 400
        items = body.get("items")
        if not isinstance(items, list):
            return jsonify({"ok": False, "error": "missing_items"}), 400
        mode = str(body.get("mode") or "merge").strip().lower()
        changed_by = str(body.get("changed_by") or "").strip()
        if mode == "replace":
            storage.clear_node_overrides()
        upserted = 0
        errors = []
        for idx, item in enumerate(items[:50000]):
            if not isinstance(item, dict):
                errors.append({"index": idx, "error": "invalid_item"})
                continue
            payload = dict(item)
            if changed_by and not payload.get("changed_by"):
                payload["changed_by"] = changed_by
            result = storage.upsert_node_override(payload)
            if result.get("ok"):
                upserted += 1
            else:
                errors.append({"index": idx, "error": result.get("error", "upsert_failed")})
        return jsonify({"ok": True, "mode": mode if mode in {"merge", "replace"} else "merge", "upserted": upserted, "errors": errors[:100]})

    return bp


def register_traffic_blueprint(app, **deps):
    app.register_blueprint(create_traffic_blueprint(**deps))


