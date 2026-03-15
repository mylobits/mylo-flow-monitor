import time


def build_mcp_autodiscovery_manifest(*, role: str, mcp_gateway_cls, web_host: str, web_port: int, netflow_port: int) -> dict:
    read_tools = sorted(list(mcp_gateway_cls.READ_TOOLS))
    write_tools = sorted(list(mcp_gateway_cls.WRITE_TOOLS))
    if role == "reader":
        allowed_tools = read_tools
    elif role in {"editor", "admin"}:
        allowed_tools = read_tools + write_tools
    else:
        allowed_tools = read_tools

    return {
        "name": "mylo-mcp-autodiscovery",
        "version": "1.0",
        "generated_unix": int(time.time()),
        "server": {
            "web_host": web_host,
            "web_port": web_port,
            "netflow_port": netflow_port,
            "timezone_hint": "server-local",
        },
        "auth": {
            "required": True,
            "supported_headers": ["Authorization: Bearer <TOKEN>", "X-MCP-Token: <TOKEN>"],
            "roles": ["reader", "editor", "admin"],
            "current_role": role,
        },
        "workflow": {
            "recommended": [
                "set_agent_presence",
                "analyze_suspicious_ips",
                "publish_agent_finding",
                "set_ui_state",
            ],
            "notes": [
                "Use analyze_suspicious_ips to score IP behavior by zone.",
                "Publish human-readable findings with reasons and recommended_action.",
                "Use set_ui_state view_mode=DIAGRAM when presenting path findings.",
            ],
        },
        "ui_actions_supported": [
            {"action": "set_view_mode", "args": {"view_mode": "MAP|DIAGRAM"}},
            {"action": "set_status_message", "args": {"message": "text"}},
        ],
        "tools": {
            "allowed": allowed_tools,
            "read_tools": read_tools,
            "write_tools": write_tools,
            "schemas": {
                "analyze_suspicious_ips": {
                    "args": {"window_sec": "int", "limit": "int", "flow_limit": "int", "include_intel": "bool", "intel_max": "int"},
                    "returns": {"items": "list[ { ip, zone, severity, score, reasons[] } ]"},
                },
                "validate_zone_integrity": {
                    "args": {"window_sec": "int", "flow_limit": "int", "min_ip_hits": "int", "autopublish_findings": "bool"},
                    "returns": {"status": "ok|warning|critical", "issues": "list", "suggestions": "dict"},
                },
                "publish_agent_finding": {
                    "args": {
                        "finding": {
                            "title": "str",
                            "ip": "str",
                            "zone": "LAN|EXTERNAL|WAN|INTERNET",
                            "severity": "low|medium|high",
                            "score": "number",
                            "summary": "str",
                            "reasons": "list[str]",
                            "recommended_action": "str",
                        }
                    },
                    "returns": {"id": "finding_id", "source": "agent"},
                },
                "set_ui_state": {
                    "args": {"action": {"action": "set_view_mode|set_status_message", "view_mode": "MAP|DIAGRAM", "message": "str"}},
                    "returns": {"ui_state": "{view_mode,last_action,last_action_unix}"},
                },
            },
        },
        "endpoints": {
            "mcp_capabilities": "/api/mcp/capabilities",
            "mcp_invoke": "/api/mcp/invoke",
            "analytics_suspicious": "/api/analytics/suspicious",
            "agent_state": "/api/agent/state",
            "agent_findings": "/api/agent/findings",
        },
    }
