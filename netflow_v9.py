# netflow_v9.py
import socket
import struct
import time
from collections import defaultdict

# NetFlow v9 field types comunes (no todos)
NF9_FIELDS = {
    1:  "IN_BYTES",
    2:  "IN_PKTS",
    4:  "PROTOCOL",
    5:  "TOS",
    6:  "TCP_FLAGS",
    7:  "L4_SRC_PORT",
    8:  "IPV4_SRC_ADDR",
    10: "INPUT_SNMP",
    11: "L4_DST_PORT",
    12: "IPV4_DST_ADDR",
    15: "IPV4_NEXT_HOP",
    14: "OUTPUT_SNMP",
    21: "LAST_SWITCHED",
    22: "FIRST_SWITCHED",
    27: "IPV6_SRC_ADDR",
    28: "IPV6_DST_ADDR",
    61: "FLOW_DIRECTION",
    82: "IF_NAME",
    83: "IF_DESC",
}

NF9_OPTION_SCOPE_FIELDS = {
    1: "scope_system",
    2: "if_index",
    3: "scope_linecard",
    4: "scope_cache",
    5: "scope_template",
}

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}

class NetFlowV9Parser:
    """
    Parser NetFlow v9:
    - Mantiene cache de templates por exporter (ip, source_id)
    - Decodifica Data FlowSets usando template_id = flowset_id (>=256)
    """
    def __init__(self, template_ttl_sec: int = 1800):
        self.template_ttl_sec = template_ttl_sec
        self.templates = defaultdict(dict)      # templates[(ip, source_id)][template_id] = [(type,len),...]
        self.templates_ts = defaultdict(dict)   # templates_ts[(ip, source_id)][template_id] = last_seen
        self.options_templates = defaultdict(dict)      # option templates[(ip, source_id)][template_id] = {"scope":[...], "options":[...]}
        self.options_templates_ts = defaultdict(dict)   # option templates timestamps
        self.interface_names = defaultdict(dict)        # interface_names[exporter_ip][if_index] = {"name":str,"last_seen":ts}

    def purge_old_templates(self, now=None):
        now = now or time.time()
        for k in list(self.templates_ts.keys()):
            for tid in list(self.templates_ts[k].keys()):
                if now - self.templates_ts[k][tid] > self.template_ttl_sec:
                    self.templates_ts[k].pop(tid, None)
                    self.templates[k].pop(tid, None)
        for k in list(self.options_templates_ts.keys()):
            for tid in list(self.options_templates_ts[k].keys()):
                if now - self.options_templates_ts[k][tid] > self.template_ttl_sec:
                    self.options_templates_ts[k].pop(tid, None)
                    self.options_templates[k].pop(tid, None)
        for exporter_ip in list(self.interface_names.keys()):
            for if_index in list(self.interface_names[exporter_ip].keys()):
                item = self.interface_names[exporter_ip].get(if_index) or {}
                if now - float(item.get("last_seen", 0) or 0) > self.template_ttl_sec:
                    self.interface_names[exporter_ip].pop(if_index, None)

    @staticmethod
    def _decode_text_or_hex(chunk: bytes) -> str:
        try:
            txt = chunk.decode("utf-8", errors="ignore").strip("\x00 ").strip()
            if txt:
                return txt
        except Exception:
            pass
        return chunk.hex()

    def _decode_field_value(self, ftype: int, flen: int, chunk: bytes, *, scope: bool = False):
        if ftype == 8 and flen == 4:
            return "src_ip", self._ipv4(chunk)
        if ftype == 12 and flen == 4:
            return "dst_ip", self._ipv4(chunk)
        if ftype == 15 and flen == 4:
            return "ipv4_next_hop", self._ipv4(chunk)
        if ftype == 27 and flen == 16:
            return "src_ip", self._ipv6(chunk)
        if ftype == 28 and flen == 16:
            return "dst_ip", self._ipv6(chunk)

        if ftype == 7 and flen == 2:
            return "src_port", self._u(chunk)
        if ftype == 11 and flen == 2:
            return "dst_port", self._u(chunk)

        if ftype == 4 and flen == 1:
            p = self._u(chunk)
            return "protocol", PROTO_MAP.get(p, str(p))

        if ftype == 61:
            return "flow_direction", self._u(chunk)

        if ftype in {82, 83}:
            key = NF9_FIELDS.get(ftype, f"FIELD_{ftype}").lower()
            return key, self._decode_text_or_hex(chunk)

        if scope:
            key = NF9_OPTION_SCOPE_FIELDS.get(ftype, f"scope_field_{ftype}")
            return key, self._u(chunk) if flen <= 8 else chunk.hex()

        key = NF9_FIELDS.get(ftype, f"FIELD_{ftype}").lower()
        return key, self._u(chunk) if flen <= 8 else chunk.hex()

    @staticmethod
    def _ipv4(b: bytes) -> str:
        return socket.inet_ntoa(b)

    @staticmethod
    def _ipv6(b: bytes) -> str:
        return socket.inet_ntop(socket.AF_INET6, b)

    @staticmethod
    def _u(b: bytes) -> int:
        return int.from_bytes(b, "big", signed=False)

    def _parse_templates_flowset(self, payload: bytes, exporter_key):
        off = 0
        L = len(payload)
        while off + 4 <= L:
            template_id, field_count = struct.unpack("!HH", payload[off:off+4])
            off += 4

            fields = []
            for _ in range(field_count):
                if off + 4 > L:
                    return
                ftype, flen = struct.unpack("!HH", payload[off:off+4])
                off += 4
                fields.append((ftype, flen))

            self.templates[exporter_key][template_id] = fields
            self.templates_ts[exporter_key][template_id] = time.time()

    def _parse_options_templates_flowset(self, payload: bytes, exporter_key):
        off = 0
        L = len(payload)
        while off + 6 <= L:
            template_id, scope_len, option_len = struct.unpack("!HHH", payload[off:off+6])
            off += 6
            if scope_len % 4 != 0 or option_len % 4 != 0:
                return

            scope_fields_n = scope_len // 4
            option_fields_n = option_len // 4
            if off + (scope_fields_n + option_fields_n) * 4 > L:
                return

            scope_fields = []
            for _ in range(scope_fields_n):
                ftype, flen = struct.unpack("!HH", payload[off:off+4])
                off += 4
                scope_fields.append((ftype, flen))

            option_fields = []
            for _ in range(option_fields_n):
                ftype, flen = struct.unpack("!HH", payload[off:off+4])
                off += 4
                option_fields.append((ftype, flen))

            self.options_templates[exporter_key][template_id] = {
                "scope": scope_fields,
                "options": option_fields,
            }
            self.options_templates_ts[exporter_key][template_id] = time.time()

    def _learn_interface_name(self, exporter_key, decoded: dict):
        exporter_ip = str(exporter_key[0])
        if_index = decoded.get("if_index")
        if not isinstance(if_index, int):
            for key in ("input_snmp", "output_snmp"):
                v = decoded.get(key)
                if isinstance(v, int) and v > 0:
                    if_index = v
                    break
        name = str(decoded.get("if_name") or decoded.get("if_desc") or "").strip()
        if isinstance(if_index, int) and if_index > 0 and name:
            self.interface_names[exporter_ip][if_index] = {"name": name, "last_seen": time.time()}

    def _parse_options_data_flowset(self, flowset_id: int, payload: bytes, exporter_key):
        tpl = self.options_templates[exporter_key].get(flowset_id)
        if not tpl:
            return []

        scope_fields = tpl.get("scope") or []
        option_fields = tpl.get("options") or []
        fields = [*scope_fields, *option_fields]
        rec_len = sum(flen for _, flen in fields)
        if rec_len <= 0:
            return []

        out = []
        off = 0
        L = len(payload)
        while off + rec_len <= L:
            rec = payload[off:off+rec_len]
            off += rec_len
            decoded = {}
            r_off = 0
            for idx, (ftype, flen) in enumerate(fields):
                chunk = rec[r_off:r_off+flen]
                r_off += flen
                is_scope = idx < len(scope_fields)
                key, val = self._decode_field_value(ftype, flen, chunk, scope=is_scope)
                decoded[key] = val
            self._learn_interface_name(exporter_key, decoded)
            out.append(decoded)
        return out

    def resolve_interface_name(self, exporter_ip: str, if_index):
        try:
            idx = int(if_index)
        except (TypeError, ValueError):
            return None
        item = self.interface_names.get(str(exporter_ip), {}).get(idx)
        if not item:
            return None
        return str(item.get("name") or "").strip() or None

    def _parse_data_flowset(self, flowset_id: int, payload: bytes, exporter_key):
        template_id = flowset_id
        if template_id not in self.templates[exporter_key]:
            return []

        fields = self.templates[exporter_key][template_id]
        rec_len = sum(flen for _, flen in fields)
        if rec_len <= 0:
            return []

        out = []
        off = 0
        L = len(payload)

        while off + rec_len <= L:
            rec = payload[off:off+rec_len]
            off += rec_len

            decoded = {}
            r_off = 0

            for ftype, flen in fields:
                chunk = rec[r_off:r_off+flen]
                r_off += flen

                key, val = self._decode_field_value(ftype, flen, chunk, scope=False)
                decoded[key] = val

            decoded["_template_id"] = template_id

            out.append(decoded)

        return out

    def parse_packet(self, data: bytes, addr):
        """
        Retorna lista de records decodificados (dict).
        Incluye header context en _* fields.
        """
        if len(data) < 20:
            return []

        version, count, sys_uptime, unix_secs, seq, source_id = struct.unpack("!HHIIII", data[:20])
        if version != 9:
            return []

        exporter_key = (addr[0], source_id)
        records = []

        off = 20
        L = len(data)

        while off + 4 <= L:
            flowset_id, length = struct.unpack("!HH", data[off:off+4])
            if length < 4 or off + length > L:
                break

            payload = data[off+4:off+length]
            off += length

            if flowset_id == 0:
                self._parse_templates_flowset(payload, exporter_key)
            elif flowset_id == 1:
                self._parse_options_templates_flowset(payload, exporter_key)
            elif flowset_id >= 256:
                if flowset_id in self.options_templates[exporter_key]:
                    self._parse_options_data_flowset(flowset_id, payload, exporter_key)
                    recs = []
                else:
                    recs = self._parse_data_flowset(flowset_id, payload, exporter_key)
                for r in recs:
                    r["_exporter"] = addr[0]
                    r["_source_id"] = source_id
                    r["_sys_uptime"] = sys_uptime
                    r["_unix_secs"] = unix_secs
                    r["_seq"] = seq
                records.extend(recs)

        return records
