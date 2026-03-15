import socket
import threading
import time
from collections import deque

from netflow_v9 import NetFlowV9Parser


class NetflowIngestionService:
    """Collector + enrichment pipeline extracted from app.py."""

    def __init__(
        self,
        *,
        socketio,
        storage,
        alert_engine,
        webhook_engine,
        trace_path_engine,
        geo_lookup,
        logger,
        parser_ttl_sec,
        recvfrom_size,
        socket_rcvbuf,
        udp_port,
    ):
        self.socketio = socketio
        self.storage = storage
        self.alert_engine = alert_engine
        self.webhook_engine = webhook_engine
        self.trace_path_engine = trace_path_engine
        self.geo_lookup = geo_lookup
        self.logger = logger
        self.parser_ttl_sec = parser_ttl_sec
        self.recvfrom_size = recvfrom_size
        self.socket_rcvbuf = socket_rcvbuf
        self.udp_port = udp_port
        self.packet_count = 0
        self.debug_lock = threading.Lock()
        self.debug_last_decoded = deque(maxlen=20)
        self.parser_ref = None

    def get_and_reset_pps(self) -> int:
        pps = self.packet_count
        self.packet_count = 0
        return pps

    def calculate_pps_loop(self):
        while True:
            self.socketio.emit("pps_update", {"pps": self.get_and_reset_pps()})
            time.sleep(1)

    @staticmethod
    def _as_int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    def _record_decoded_debug(self, parser: NetFlowV9Parser, flow: dict):
        exporter_ip = flow.get("_exporter")
        input_snmp = self._as_int(flow.get("input_snmp"))
        output_snmp = self._as_int(flow.get("output_snmp"))
        item = {
            "captured_at_unix": int(time.time()),
            "template_id": flow.get("_template_id"),
            "source_id": flow.get("_source_id"),
            "seq": flow.get("_seq"),
            "sys_uptime": flow.get("_sys_uptime"),
            "unix_secs": flow.get("_unix_secs"),
            "exporter_ip": exporter_ip,
            "src_ip": flow.get("src_ip"),
            "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"),
            "dst_port": flow.get("dst_port"),
            "input_snmp": input_snmp,
            "output_snmp": output_snmp,
            "input_if_name": parser.resolve_interface_name(exporter_ip, input_snmp) if parser else None,
            "output_if_name": parser.resolve_interface_name(exporter_ip, output_snmp) if parser else None,
            "ipv4_next_hop": flow.get("ipv4_next_hop"),
            "flow_direction": flow.get("flow_direction"),
            "bytes": flow.get("in_bytes"),
            "packets": flow.get("in_pkts"),
        }
        with self.debug_lock:
            self.debug_last_decoded.appendleft(item)

    def get_recent_decoded_debug(self, limit: int = 20):
        n = max(1, min(200, int(limit or 20)))
        with self.debug_lock:
            return list(self.debug_last_decoded)[:n]

    def get_interface_name_map(self):
        parser = self.parser_ref
        if not parser:
            return {}
        out = {}
        for exporter_ip, mapping in parser.interface_names.items():
            out[str(exporter_ip)] = {
                str(idx): str((item or {}).get("name") or "")
                for idx, item in mapping.items()
                if str((item or {}).get("name") or "").strip()
            }
        return out

    def build_enriched_payload(self, flow: dict) -> dict:
        src_ip = flow.get("src_ip")
        dst_ip = flow.get("dst_ip")
        exporter_ip = flow.get("_exporter")
        input_snmp = flow.get("input_snmp")
        output_snmp = flow.get("output_snmp")
        parser = self.parser_ref

        geo_src = self.geo_lookup(src_ip)
        geo_dst = self.geo_lookup(dst_ip)

        first_sw = flow.get("first_switched")
        last_sw = flow.get("last_switched")

        duration_ms = None
        if isinstance(first_sw, int) and isinstance(last_sw, int) and last_sw >= first_sw:
            duration_ms = last_sw - first_sw

        return {
            "unix_secs": flow.get("_unix_secs"),
            "exporter_ip": exporter_ip,
            "next_hop_ip": flow.get("ipv4_next_hop"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": flow.get("src_port"),
            "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"),
            "in_bytes": flow.get("in_bytes"),
            "in_pkts": flow.get("in_pkts"),
            "input_snmp": input_snmp,
            "output_snmp": output_snmp,
            "input_if_name": parser.resolve_interface_name(exporter_ip, input_snmp) if parser else None,
            "output_if_name": parser.resolve_interface_name(exporter_ip, output_snmp) if parser else None,
            "flow_direction": flow.get("flow_direction"),
            "tcp_flags": flow.get("tcp_flags"),
            "tos": flow.get("tos"),
            "first_switched": first_sw,
            "last_switched": last_sw,
            "duration_ms": duration_ms,
            "src_lat": geo_src["lat"],
            "src_lon": geo_src["lon"],
            "dst_lat": geo_dst["lat"],
            "dst_lon": geo_dst["lon"],
            "src_country": geo_src["country"],
            "dst_country": geo_dst["country"],
        }

    def collect_loop(self, alerts_recent):
        parser = NetFlowV9Parser(template_ttl_sec=self.parser_ttl_sec)
        self.parser_ref = parser

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.socket_rcvbuf)
        except OSError as exc:
            self.logger.warning("set_sock_rcvbuf_failed value=%s error=%s", self.socket_rcvbuf, exc)

        try:
            sock.bind(("0.0.0.0", self.udp_port))
        except OSError as exc:
            self.logger.exception("netflow_bind_failed port=%s error=%s", self.udp_port, exc)
            return

        self.logger.info("netflow_collector_listening udp_port=%s", self.udp_port)

        while True:
            try:
                data, addr = sock.recvfrom(self.recvfrom_size)
                self.packet_count += 1

                flows = parser.parse_packet(data, addr)
                if not flows:
                    continue

                for flow in flows:
                    self._record_decoded_debug(parser, flow)
                    payload = self.build_enriched_payload(flow)
                    self.trace_path_engine.enrich_flow_payload(payload)

                    if not payload.get("src_ip") or not payload.get("dst_ip") or not payload.get("protocol"):
                        continue

                    self.socketio.emit("new_connection", payload)
                    self.storage.enqueue_flow(payload)

                    for alert in self.alert_engine.process(payload):
                        alerts_recent.append(alert)
                        self.storage.save_alert(alert)
                        self.webhook_engine.enqueue_alert(alert)
                        self.socketio.emit("new_alert", alert)

                parser.purge_old_templates()
            except OSError as exc:
                self.logger.warning("collector_socket_error error=%s", exc)
                time.sleep(0.2)
            except ValueError as exc:
                self.logger.debug("collector_value_error error=%s", exc)
            except Exception:
                self.logger.exception("collector_unexpected_error")
