import logging
import os
import queue
import sqlite3
import threading
import time
import json
from datetime import UTC, datetime

DB_NAME = os.getenv("MYLO_DB_NAME", "network_logs.db")
DB_TIMEOUT_SEC = float(os.getenv("MYLO_DB_TIMEOUT_SEC", "30"))
WRITE_QUEUE_MAX = int(os.getenv("MYLO_WRITE_QUEUE_MAX", "50000"))
WRITE_BATCH_SIZE = int(os.getenv("MYLO_WRITE_BATCH_SIZE", "200"))
WRITE_FLUSH_SEC = float(os.getenv("MYLO_WRITE_FLUSH_SEC", "0.5"))

LOGGER = logging.getLogger("mylo.storage")

INSERT_SQL = """
INSERT INTO flow_logs (
    timestamp, unix_secs, exporter_ip, next_hop_ip,
    src_ip, dst_ip, src_port, dst_port,
    protocol, in_bytes, in_pkts, input_snmp, output_snmp,
    tcp_flags, tos,
    first_switched, last_switched, duration_ms,
    src_country, dst_country, src_lat, src_lon, dst_lat, dst_lon
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_write_queue = queue.Queue(maxsize=WRITE_QUEUE_MAX)
_stop_event = threading.Event()
_writer_thread = None


def _connect():
    conn = sqlite3.connect(DB_NAME, timeout=DB_TIMEOUT_SEC, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _row_from_payload(payload: dict):
    return (
        datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
        payload.get("unix_secs"),
        payload.get("exporter_ip"),
        payload.get("next_hop_ip"),
        payload.get("src_ip"),
        payload.get("dst_ip"),
        payload.get("src_port"),
        payload.get("dst_port"),
        payload.get("protocol"),
        payload.get("in_bytes"),
        payload.get("in_pkts"),
        payload.get("input_snmp"),
        payload.get("output_snmp"),
        payload.get("tcp_flags"),
        payload.get("tos"),
        payload.get("first_switched"),
        payload.get("last_switched"),
        payload.get("duration_ms"),
        payload.get("src_country"),
        payload.get("dst_country"),
        payload.get("src_lat"),
        payload.get("src_lon"),
        payload.get("dst_lat"),
        payload.get("dst_lon"),
    )


def init_db():
    with _connect() as conn:
        cur = conn.cursor()

        cur.execute(
            """
        CREATE TABLE IF NOT EXISTS flow_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME,
            unix_secs INTEGER,
            exporter_ip TEXT,
            next_hop_ip TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            protocol TEXT,
            in_bytes INTEGER,
            in_pkts INTEGER,
            input_snmp INTEGER,
            output_snmp INTEGER,
            tcp_flags INTEGER,
            tos INTEGER,
            first_switched INTEGER,
            last_switched INTEGER,
            duration_ms INTEGER,
            src_country TEXT,
            dst_country TEXT,
            src_lat REAL,
            src_lon REAL,
            dst_lat REAL,
            dst_lon REAL
        )
        """
        )

        # Backward-compatible schema migration for existing DBs.
        cols = {row[1] for row in cur.execute("PRAGMA table_info(flow_logs)").fetchall()}
        if "next_hop_ip" not in cols:
            cur.execute("ALTER TABLE flow_logs ADD COLUMN next_hop_ip TEXT")
        if "input_snmp" not in cols:
            cur.execute("ALTER TABLE flow_logs ADD COLUMN input_snmp INTEGER")
        if "output_snmp" not in cols:
            cur.execute("ALTER TABLE flow_logs ADD COLUMN output_snmp INTEGER")

        cur.execute(
            """
        CREATE TABLE IF NOT EXISTS alert_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME,
            unix_secs INTEGER,
            alert_type TEXT,
            severity TEXT,
            src_ip TEXT,
            rule_id TEXT,
            rule_name TEXT,
            details_json TEXT
        )
        """
        )

        cur.execute(
            """
        CREATE TABLE IF NOT EXISTS node_overrides (
            key TEXT PRIMARY KEY,
            entity_type TEXT,
            custom_label TEXT,
            custom_role TEXT,
            custom_zone TEXT,
            notes TEXT,
            hidden INTEGER DEFAULT 0,
            created_at DATETIME,
            changed_by TEXT,
            updated_at DATETIME
        )
        """
        )

        cols_ovr = {row[1] for row in cur.execute("PRAGMA table_info(node_overrides)").fetchall()}
        if "created_at" not in cols_ovr:
            cur.execute("ALTER TABLE node_overrides ADD COLUMN created_at DATETIME")
        if "changed_by" not in cols_ovr:
            cur.execute("ALTER TABLE node_overrides ADD COLUMN changed_by TEXT")

        cur.execute("CREATE INDEX IF NOT EXISTS ix_flow_ts ON flow_logs(timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_flow_id ON flow_logs(id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_flow_unix ON flow_logs(unix_secs)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_flow_src ON flow_logs(src_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_flow_dst ON flow_logs(dst_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_alert_unix ON alert_logs(unix_secs)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_alert_rule ON alert_logs(rule_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_alert_src ON alert_logs(src_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_node_ovr_entity ON node_overrides(entity_type)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_node_ovr_updated ON node_overrides(updated_at)")

        conn.commit()


def _sanitize_node_override_row(payload: dict) -> dict:
    p = payload if isinstance(payload, dict) else {}
    key = str(p.get("key") or "").strip()
    entity_type = str(p.get("entity_type") or "node").strip().lower()
    if entity_type not in {"node", "interface", "host", "subnet", "destination", "ip"}:
        entity_type = "node"
    custom_label = str(p.get("custom_label") or "").strip()[:160]
    custom_role = str(p.get("custom_role") or "").strip().lower()[:32]
    custom_zone = str(p.get("custom_zone") or "").strip()[:64]
    notes = str(p.get("notes") or "").strip()[:2000]
    hidden = 1 if bool(p.get("hidden")) else 0
    changed_by = str(p.get("changed_by") or "").strip()[:120]

    if not key:
        return {
            "key": "",
            "entity_type": entity_type,
            "custom_label": custom_label,
            "custom_role": custom_role,
            "custom_zone": custom_zone,
            "notes": notes,
            "hidden": hidden,
            "changed_by": changed_by,
        }

    # Stable/namespaced key normalization for portability.
    if key.startswith("node:"):
        raw = key[5:]
        if raw.startswith("ifin:") or raw.startswith("ifout:"):
            parts = raw.split(":")
            if len(parts) >= 3:
                exp_ip = str(parts[1]).strip()
                idx = str(parts[2]).strip()
                if exp_ip and idx:
                    key = f"exporter:{exp_ip}:if:{idx}"
                    entity_type = "interface"
        elif raw.startswith("ip:"):
            key = raw
            entity_type = "ip"
        else:
            key = f"node:{raw}"
            entity_type = "node"

    if key.startswith("ifin:") or key.startswith("ifout:"):
        parts = key.split(":")
        if len(parts) >= 3:
            key = f"exporter:{parts[1]}:if:{parts[2]}"
            entity_type = "interface"

    if key.startswith("exporter:") and ":if:" in key:
        entity_type = "interface"
    elif key.startswith("ip:"):
        entity_type = "ip" if entity_type in {"node", "host", "destination", "ip"} else entity_type
    elif key.startswith("subnet:"):
        entity_type = "subnet"
    elif key.startswith("asn:"):
        entity_type = "destination"

    return {
        "key": key,
        "entity_type": entity_type,
        "custom_label": custom_label,
        "custom_role": custom_role,
        "custom_zone": custom_zone,
        "notes": notes,
        "hidden": hidden,
        "changed_by": changed_by,
    }


def upsert_node_override(payload: dict) -> dict:
    row = _sanitize_node_override_row(payload)
    if not row["key"]:
        return {"ok": False, "error": "missing_key"}
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO node_overrides (
                key, entity_type, custom_label, custom_role, custom_zone, notes, hidden, created_at, changed_by, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                entity_type=excluded.entity_type,
                custom_label=excluded.custom_label,
                custom_role=excluded.custom_role,
                custom_zone=excluded.custom_zone,
                notes=excluded.notes,
                hidden=excluded.hidden,
                changed_by=excluded.changed_by,
                updated_at=excluded.updated_at
            """,
            (
                row["key"],
                row["entity_type"],
                row["custom_label"],
                row["custom_role"],
                row["custom_zone"],
                row["notes"],
                row["hidden"],
                now,
                row["changed_by"],
                now,
            ),
        )
        conn.commit()
        cur.execute(
            """
            SELECT key, entity_type, custom_label, custom_role, custom_zone, notes, hidden, created_at, changed_by, updated_at
            FROM node_overrides
            WHERE key = ?
            """,
            (row["key"],),
        )
        saved = cur.fetchone()
    out = dict(row)
    if saved:
        cols = ["key", "entity_type", "custom_label", "custom_role", "custom_zone", "notes", "hidden", "created_at", "changed_by", "updated_at"]
        out = dict(zip(cols, saved))
    else:
        out["created_at"] = now
        out["updated_at"] = now
    out["ok"] = True
    return out


def delete_node_override(key: str) -> bool:
    k = str(key or "").strip()
    if not k:
        return False
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM node_overrides WHERE key = ?", (k,))
        conn.commit()
        return cur.rowcount > 0


def list_node_overrides(limit: int = 5000):
    lim = max(1, min(10000, int(limit or 5000)))
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT key, entity_type, custom_label, custom_role, custom_zone, notes, hidden, created_at, changed_by, updated_at
            FROM node_overrides
            ORDER BY updated_at DESC, key ASC
            LIMIT ?
            """,
            (lim,),
        )
        return [dict(r) for r in cur.fetchall()]


def clear_node_overrides():
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM node_overrides")
        conn.commit()
        return int(cur.rowcount or 0)


def save_to_db(payload: dict):
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(INSERT_SQL, _row_from_payload(payload))
        conn.commit()


def _flush_batch(conn, cur, batch):
    if not batch:
        return
    cur.executemany(INSERT_SQL, batch)
    conn.commit()


def _writer_loop():
    LOGGER.info(
        "writer_started db=%s queue_max=%s batch=%s flush_sec=%s",
        DB_NAME,
        WRITE_QUEUE_MAX,
        WRITE_BATCH_SIZE,
        WRITE_FLUSH_SEC,
    )

    with _connect() as conn:
        cur = conn.cursor()
        pending = []
        last_flush = time.monotonic()

        while not _stop_event.is_set() or not _write_queue.empty() or pending:
            timeout = max(0.05, WRITE_FLUSH_SEC - (time.monotonic() - last_flush))

            try:
                payload = _write_queue.get(timeout=timeout)
                pending.append(_row_from_payload(payload))
            except queue.Empty:
                pass

            while len(pending) < WRITE_BATCH_SIZE:
                try:
                    payload = _write_queue.get_nowait()
                except queue.Empty:
                    break
                pending.append(_row_from_payload(payload))

            should_flush = (
                len(pending) >= WRITE_BATCH_SIZE
                or (pending and (time.monotonic() - last_flush) >= WRITE_FLUSH_SEC)
                or (_stop_event.is_set() and pending)
            )

            if should_flush:
                try:
                    _flush_batch(conn, cur, pending)
                    pending.clear()
                    last_flush = time.monotonic()
                except sqlite3.Error as exc:
                    LOGGER.exception("writer_flush_failed error=%s", exc)
                    time.sleep(0.2)

    LOGGER.info("writer_stopped")


def start_writer():
    global _writer_thread

    if _writer_thread and _writer_thread.is_alive():
        return

    _stop_event.clear()
    _writer_thread = threading.Thread(target=_writer_loop, daemon=True, name="db-writer")
    _writer_thread.start()


def stop_writer(timeout_sec: float = 5.0):
    global _writer_thread

    if not _writer_thread:
        return

    _stop_event.set()
    _writer_thread.join(timeout=timeout_sec)

    if _writer_thread.is_alive():
        LOGGER.warning("writer_stop_timeout timeout_sec=%s", timeout_sec)
    _writer_thread = None


def enqueue_flow(payload: dict):
    try:
        _write_queue.put_nowait(payload)
    except queue.Full:
        LOGGER.warning("writer_queue_full_dropping_flow")


def save_alert(alert: dict):
    if not isinstance(alert, dict):
        return
    unix_secs = alert.get("ts")
    try:
        unix_secs = int(unix_secs) if unix_secs is not None else int(time.time())
    except (TypeError, ValueError):
        unix_secs = int(time.time())

    row = (
        datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
        unix_secs,
        str(alert.get("type") or ""),
        str(alert.get("severity") or ""),
        str(alert.get("src_ip") or ""),
        str(alert.get("rule_id") or ""),
        str(alert.get("rule_name") or ""),
        json.dumps(alert, ensure_ascii=True),
    )

    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO alert_logs (
                timestamp, unix_secs, alert_type, severity, src_ip, rule_id, rule_name, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )
        conn.commit()


def fetch_after_id(after_id: int, limit: int = 500):
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT *
            FROM flow_logs
            WHERE id > ?
            ORDER BY id ASC
            LIMIT ?
        """,
            (after_id, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def fetch_range_unix(start_unix: int, end_unix: int, limit: int = 5000):
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT *
            FROM flow_logs
            WHERE unix_secs IS NOT NULL
              AND unix_secs BETWEEN ? AND ?
            ORDER BY unix_secs ASC, id ASC
            LIMIT ?
        """,
            (start_unix, end_unix, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_min_max_unix():
    with _connect() as conn:
        cur = conn.cursor()
        cur.execute("SELECT MIN(unix_secs), MAX(unix_secs) FROM flow_logs WHERE unix_secs IS NOT NULL")
        row = cur.fetchone()
        return {"min": row[0], "max": row[1]}


def _window_cutoff(window_sec: int) -> int:
    if window_sec <= 0:
        return 0
    return int(time.time()) - int(window_sec)


def _clamp_limit(limit: int, max_limit: int = 200) -> int:
    try:
        value = int(limit)
    except (TypeError, ValueError):
        value = 10
    return max(1, min(value, max_limit))


def get_top_sources(window_sec: int = 300, limit: int = 10):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                src_ip,
                COUNT(*) AS flows,
                COALESCE(SUM(in_bytes), 0) AS bytes,
                COALESCE(SUM(in_pkts), 0) AS pkts
            FROM flow_logs
            WHERE src_ip IS NOT NULL
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY src_ip
            ORDER BY bytes DESC, flows DESC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_top_destinations(window_sec: int = 300, limit: int = 10):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                dst_ip,
                COUNT(*) AS flows,
                COALESCE(SUM(in_bytes), 0) AS bytes,
                COALESCE(SUM(in_pkts), 0) AS pkts
            FROM flow_logs
            WHERE dst_ip IS NOT NULL
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY dst_ip
            ORDER BY bytes DESC, flows DESC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_top_ports(window_sec: int = 300, limit: int = 10):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                dst_port,
                COUNT(*) AS flows,
                COALESCE(SUM(in_bytes), 0) AS bytes
            FROM flow_logs
            WHERE dst_port IS NOT NULL
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY dst_port
            ORDER BY flows DESC, bytes DESC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_top_countries(window_sec: int = 300, limit: int = 10):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                dst_country AS country,
                COUNT(*) AS flows,
                COALESCE(SUM(in_bytes), 0) AS bytes
            FROM flow_logs
            WHERE dst_country IS NOT NULL
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY dst_country
            ORDER BY flows DESC, bytes DESC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_tcp_flags_breakdown(window_sec: int = 300):
    cutoff = _window_cutoff(window_sec)
    bit_map = [
        (1, "FIN"),
        (2, "SYN"),
        (4, "RST"),
        (8, "PSH"),
        (16, "ACK"),
        (32, "URG"),
        (64, "ECE"),
        (128, "CWR"),
    ]
    counters = {name: 0 for _, name in bit_map}

    with _connect() as conn:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT tcp_flags, COUNT(*) AS cnt
            FROM flow_logs
            WHERE tcp_flags IS NOT NULL
              AND protocol = 'TCP'
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY tcp_flags
            """,
            (cutoff,),
        )
        rows = cur.fetchall()

    for flag_value, count in rows:
        try:
            fv = int(flag_value)
        except (TypeError, ValueError):
            continue
        for bit, label in bit_map:
            if fv & bit:
                counters[label] += int(count or 0)

    return counters


def get_scan_candidates(window_sec: int = 300, limit: int = 20, min_unique_ports: int = 15, min_unique_dsts: int = 10):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                src_ip,
                COUNT(*) AS flows,
                COUNT(DISTINCT dst_port) AS unique_ports,
                COUNT(DISTINCT dst_ip) AS unique_dsts,
                COALESCE(SUM(in_bytes), 0) AS bytes
            FROM flow_logs
            WHERE src_ip IS NOT NULL
              AND dst_ip IS NOT NULL
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY src_ip
            HAVING unique_ports >= ? OR unique_dsts >= ?
            ORDER BY unique_ports DESC, unique_dsts DESC, flows DESC
            LIMIT ?
            """,
            (cutoff, int(min_unique_ports), int(min_unique_dsts), limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_top_conversations(window_sec: int = 300, limit: int = 20, protocol: str | None = None):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit)
    proto = (protocol or "").strip().upper()
    use_proto = proto in {"TCP", "UDP", "ICMP"}

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        if use_proto:
            cur.execute(
                """
                SELECT
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol,
                    COUNT(*) AS flows,
                    COALESCE(SUM(in_bytes), 0) AS bytes,
                    COALESCE(SUM(in_pkts), 0) AS pkts
                FROM flow_logs
                WHERE src_ip IS NOT NULL
                  AND dst_ip IS NOT NULL
                  AND unix_secs IS NOT NULL
                  AND unix_secs >= ?
                  AND protocol = ?
                GROUP BY src_ip, src_port, dst_ip, dst_port, protocol
                ORDER BY bytes DESC, flows DESC
                LIMIT ?
                """,
                (cutoff, proto, limit),
            )
        else:
            cur.execute(
                """
                SELECT
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol,
                    COUNT(*) AS flows,
                    COALESCE(SUM(in_bytes), 0) AS bytes,
                    COALESCE(SUM(in_pkts), 0) AS pkts
                FROM flow_logs
                WHERE src_ip IS NOT NULL
                  AND dst_ip IS NOT NULL
                  AND unix_secs IS NOT NULL
                  AND unix_secs >= ?
                GROUP BY src_ip, src_port, dst_ip, dst_port, protocol
                ORDER BY bytes DESC, flows DESC
                LIMIT ?
                """,
                (cutoff, limit),
            )
        return [dict(r) for r in cur.fetchall()]


def get_host_anomalies(window_sec: int = 300, baseline_windows: int = 6, limit: int = 20, min_current_bytes: int = 100_000):
    cutoff_now = _window_cutoff(window_sec)
    cutoff_base_start = cutoff_now - (int(window_sec) * int(max(1, baseline_windows)))
    limit = _clamp_limit(limit)
    min_current_bytes = max(1, int(min_current_bytes))

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                src_ip,
                COALESCE(SUM(CASE WHEN unix_secs >= ? THEN in_bytes ELSE 0 END), 0) AS current_bytes,
                COALESCE(SUM(CASE WHEN unix_secs >= ? AND unix_secs < ? THEN in_bytes ELSE 0 END), 0) AS baseline_total_bytes,
                COALESCE(SUM(CASE WHEN unix_secs >= ? THEN 1 ELSE 0 END), 0) AS current_flows
            FROM flow_logs
            WHERE src_ip IS NOT NULL
              AND unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY src_ip
            """,
            (cutoff_now, cutoff_base_start, cutoff_now, cutoff_now, cutoff_base_start),
        )
        rows = [dict(r) for r in cur.fetchall()]

    out = []
    denom_windows = max(1, int(baseline_windows))
    for row in rows:
        current_bytes = int(row.get("current_bytes") or 0)
        if current_bytes < min_current_bytes:
            continue
        baseline_total = int(row.get("baseline_total_bytes") or 0)
        baseline_avg = baseline_total / denom_windows
        anomaly_score = current_bytes / max(1.0, baseline_avg)
        out.append(
            {
                "src_ip": row.get("src_ip"),
                "current_bytes": current_bytes,
                "baseline_avg_bytes": int(baseline_avg),
                "current_flows": int(row.get("current_flows") or 0),
                "anomaly_score": round(anomaly_score, 2),
            }
        )

    out.sort(key=lambda x: (x["anomaly_score"], x["current_bytes"]), reverse=True)
    return out[:limit]


def fetch_flows_range_with_limit(start_unix: int, end_unix: int, limit: int = 200000):
    limit = max(1, min(int(limit or 200000), 500000))
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT *
            FROM flow_logs
            WHERE unix_secs IS NOT NULL
              AND unix_secs BETWEEN ? AND ?
            ORDER BY unix_secs ASC, id ASC
            LIMIT ?
            """,
            (int(start_unix), int(end_unix), limit),
        )
        return [dict(r) for r in cur.fetchall()]


def get_alert_rule_stats(window_sec: int = 3600, limit: int = 50):
    cutoff = _window_cutoff(window_sec)
    limit = _clamp_limit(limit, max_limit=500)
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                COALESCE(NULLIF(rule_id, ''), alert_type) AS rule_key,
                MAX(COALESCE(rule_name, '')) AS rule_name,
                COUNT(*) AS hits,
                COUNT(DISTINCT src_ip) AS unique_src_ips,
                MAX(unix_secs) AS last_seen_unix
            FROM alert_logs
            WHERE unix_secs IS NOT NULL
              AND unix_secs >= ?
            GROUP BY COALESCE(NULLIF(rule_id, ''), alert_type)
            ORDER BY hits DESC, unique_src_ips DESC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        return [dict(r) for r in cur.fetchall()]
