import unittest

from mylo_app.services.autodiscovery import build_mcp_autodiscovery_manifest


class _GatewayStub:
    READ_TOOLS = {"analyze_suspicious_ips", "validate_zone_integrity"}
    WRITE_TOOLS = {"publish_agent_finding", "set_ui_state"}


class AutodiscoveryManifestTests(unittest.TestCase):
    def test_manifest_contract_for_reader_role(self):
        out = build_mcp_autodiscovery_manifest(
            role="reader",
            mcp_gateway_cls=_GatewayStub,
            web_host="0.0.0.0",
            web_port=5000,
            netflow_port=2056,
        )

        self.assertEqual(out["name"], "mylo-mcp-autodiscovery")
        self.assertEqual(out["auth"]["current_role"], "reader")
        self.assertEqual(out["server"]["web_port"], 5000)
        self.assertIn("generated_unix", out)
        self.assertIn("tools", out)
        self.assertIn("allowed", out["tools"])
        self.assertEqual(out["tools"]["allowed"], sorted(list(_GatewayStub.READ_TOOLS)))
        self.assertIn("mcp_capabilities", out["endpoints"])

    def test_manifest_contract_for_admin_includes_write_tools(self):
        out = build_mcp_autodiscovery_manifest(
            role="admin",
            mcp_gateway_cls=_GatewayStub,
            web_host="0.0.0.0",
            web_port=5000,
            netflow_port=2056,
        )

        allowed = out["tools"]["allowed"]
        for tool_name in _GatewayStub.READ_TOOLS | _GatewayStub.WRITE_TOOLS:
            self.assertIn(tool_name, allowed)


if __name__ == "__main__":
    unittest.main()
