import socket
import struct
import unittest

from netflow_v9 import NetFlowV9Parser


class NetflowParserTests(unittest.TestCase):
    def test_parse_short_packet_returns_empty(self):
        p = NetFlowV9Parser()
        self.assertEqual(p.parse_packet(b"\x00\x01", ("127.0.0.1", 9999)), [])

    def test_parse_non_v9_packet_returns_empty(self):
        p = NetFlowV9Parser()
        data = b"\x00\x05" + (b"\x00" * 18)
        self.assertEqual(p.parse_packet(data, ("127.0.0.1", 9999)), [])

    def test_parse_valid_v9_template_and_data_packet(self):
        p = NetFlowV9Parser()

        template_payload = struct.pack(
            "!HH" + "HH" * 6,
            256,
            6,
            8,
            4,
            12,
            4,
            7,
            2,
            11,
            2,
            4,
            1,
            1,
            4,
        )
        template_flowset = struct.pack("!HH", 0, 4 + len(template_payload)) + template_payload

        rec = (
            socket.inet_aton("10.1.1.10")
            + socket.inet_aton("8.8.8.8")
            + struct.pack("!H", 55555)
            + struct.pack("!H", 443)
            + struct.pack("!B", 6)
            + struct.pack("!I", 1234)
        )
        data_flowset = struct.pack("!HH", 256, 4 + len(rec)) + rec

        header = struct.pack("!HHIIII", 9, 2, 1000, 1_700_000_000, 99, 77)
        packet = header + template_flowset + data_flowset

        out = p.parse_packet(packet, ("198.51.100.50", 2056))
        self.assertEqual(len(out), 1)
        row = out[0]
        self.assertEqual(row["src_ip"], "10.1.1.10")
        self.assertEqual(row["dst_ip"], "8.8.8.8")
        self.assertEqual(row["src_port"], 55555)
        self.assertEqual(row["dst_port"], 443)
        self.assertEqual(row["protocol"], "TCP")
        self.assertEqual(row["in_bytes"], 1234)
        self.assertEqual(row["_exporter"], "198.51.100.50")
        self.assertEqual(row["_source_id"], 77)

    def test_parse_field_mapping_for_snmp_next_hop_direction(self):
        p = NetFlowV9Parser()

        # template 257:
        # src_ip, dst_ip, src_port, dst_port, protocol, in_bytes, in_pkts, input_snmp, output_snmp, ipv4_next_hop, flow_direction
        template_payload = struct.pack(
            "!HH" + "HH" * 11,
            257,
            11,
            8,
            4,
            12,
            4,
            7,
            2,
            11,
            2,
            4,
            1,
            1,
            4,
            2,
            4,
            10,
            2,
            14,
            2,
            15,
            4,
            61,
            1,
        )
        template_flowset = struct.pack("!HH", 0, 4 + len(template_payload)) + template_payload

        rec = (
            socket.inet_aton("198.51.100.122")
            + socket.inet_aton("45.197.65.182")
            + struct.pack("!H", 53244)
            + struct.pack("!H", 443)
            + struct.pack("!B", 6)
            + struct.pack("!I", 987654)
            + struct.pack("!I", 1234)
            + struct.pack("!H", 8)
            + struct.pack("!H", 2)
            + socket.inet_aton("198.51.100.1")
            + struct.pack("!B", 1)
        )
        data_flowset = struct.pack("!HH", 257, 4 + len(rec)) + rec

        header = struct.pack("!HHIIII", 9, 2, 2000, 1_700_000_111, 120, 9)
        packet = header + template_flowset + data_flowset

        out = p.parse_packet(packet, ("198.51.100.1", 2056))
        self.assertEqual(len(out), 1)
        row = out[0]
        self.assertEqual(row["input_snmp"], 8)
        self.assertEqual(row["output_snmp"], 2)
        self.assertEqual(row["ipv4_next_hop"], "198.51.100.1")
        self.assertEqual(row["flow_direction"], 1)
        self.assertEqual(row["in_bytes"], 987654)
        self.assertEqual(row["in_pkts"], 1234)

    def test_parse_options_template_and_learn_interface_name(self):
        p = NetFlowV9Parser()

        # Options template id 300:
        # scope: if_index(type=2,len=4), option: if_name(type=82,len=8)
        opt_tpl_payload = struct.pack(
            "!HHH" + "HH" * 2,
            300,
            4,   # scope length in bytes
            4,   # option length in bytes
            2,
            4,
            82,
            8,
        )
        opt_tpl_flowset = struct.pack("!HH", 1, 4 + len(opt_tpl_payload)) + opt_tpl_payload

        opt_data_rec = struct.pack("!I", 8) + b"vlan15\x00\x00"
        opt_data_flowset = struct.pack("!HH", 300, 4 + len(opt_data_rec)) + opt_data_rec

        header = struct.pack("!HHIIII", 9, 2, 2500, 1_700_000_222, 121, 9)
        packet = header + opt_tpl_flowset + opt_data_flowset

        out = p.parse_packet(packet, ("198.51.100.1", 2056))
        self.assertEqual(out, [])
        self.assertEqual(p.resolve_interface_name("198.51.100.1", 8), "vlan15")


if __name__ == "__main__":
    unittest.main()
