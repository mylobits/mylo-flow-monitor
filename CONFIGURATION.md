# Configuration

## Environment Variables
Use `.env` (see `.env.example`). Key variables:

### Core
- `MYLO_WEB_HOST` (default `0.0.0.0`)
- `MYLO_WEB_PORT` (default `5000`)
- `MYLO_LOG_LEVEL` (default `INFO`)

### NetFlow Ingestion
- `MYLO_NETFLOW_PORT` (default `2056`)
- `MYLO_SOCKET_RCVBUF` (default `4194304`)
- `MYLO_RECVFROM_SIZE` (default `8192`)
- `MYLO_TEMPLATE_TTL_SEC` (default `1800`)

### Classification / Geo
- `MYLO_LOCAL_CIDRS` (comma-separated CIDRs)
- `MYLO_LOCAL_LAT`, `MYLO_LOCAL_LON`
- `MYLO_GEOIP_PATH` (default `geoip/GeoLite2-City.mmdb`)

### Storage
- `MYLO_DB_NAME` (default `network_logs.db`)
- `MYLO_DB_TIMEOUT_SEC`
- `MYLO_WRITE_QUEUE_MAX`
- `MYLO_WRITE_BATCH_SIZE`
- `MYLO_WRITE_FLUSH_SEC`

### Feature Config Files
- `MYLO_APP_SETTINGS_FILE`
- `MYLO_ALERT_RULES_FILE`
- `MYLO_ALERT_SETUP_FILE`
- `MYLO_WEBHOOK_CONFIG_FILE`
- `MYLO_THREAT_INTEL_CONFIG_FILE`
- `MYLO_MCP_CONFIG_FILE`
- `MYLO_AGENT_STATE_FILE`

## Optional Settings
- Threat intel providers (Shodan/AbuseIPDB/OTX)
- Webhook integration for alert forwarding
- MCP gateway and token-based API access
- Host profiler and WAN path tuning in app settings

## Exporter Expectations (NetFlow v9)
Recommended fields include:
- `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`
- `L4_SRC_PORT`, `L4_DST_PORT`
- `IN_BYTES`, `IN_PKTS`
- `INPUT_SNMP`, `OUTPUT_SNMP`
- `IPV4_NEXT_HOP` (optional)
- `DIRECTION` (if available)

## SNMP / Interface Notes
- Interface-based topology requires valid `input_snmp`/`output_snmp` from exporter.
- Interface names are learned from exporter/options data when available.
- Node correction remains optional metadata and does not replace raw identity.

## Default Ports
- UDP 2056: NetFlow collector
- TCP 5000: Web UI/API

## Database Location
- Default: `network_logs.db` in app working directory.
- In installed service mode: `/opt/mylo-flow-monitor/network_logs.db`.
