# Requirements

## Minimum (small lab)
- CPU: 2 vCPU
- RAM: 2 GB
- Storage: 5 GB free
- Network: exporter can reach UDP collector port

## Recommended (production SMB)
- CPU: 4+ vCPU
- RAM: 4-8 GB
- Storage: 20+ GB SSD
- Network: low packet loss path from exporters

## Storage Estimate
Depends on flow rate and retention window.
- Very rough baseline:
  - 100 flows/sec can generate millions of rows/day.
- Plan for SQLite growth and backups/rotation.

## Expected Load Guidance
- For sustained high PPS, tune:
  - `MYLO_WRITE_QUEUE_MAX`
  - `MYLO_WRITE_BATCH_SIZE`
  - `MYLO_WRITE_FLUSH_SEC`
- Use faster disk if ingestion lag appears.

## External Requirements
- Python 3.10+
- GeoIP DB file for geo enrichment (optional but recommended)
- Internet access only if optional intel/webhook providers are enabled
