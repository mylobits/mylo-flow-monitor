# GeoIP Data

This project does not bundle GeoLite2 database binaries in the public repository.

## Required file
- `GeoLite2-City.mmdb`

## Setup
1. Download GeoLite2 City from MaxMind (subject to MaxMind terms/license).
2. Place the file at:
   - `geoip/GeoLite2-City.mmdb`
   or set `MYLO_GEOIP_PATH` in `.env`.

Without this file, GeoIP enrichment is reduced/disabled but flow ingestion still works.
