import ipaddress

from geoip2 import database
from geoip2.errors import AddressNotFoundError, GeoIP2Error


class GeoIPService:
    def __init__(self, *, geoip_path: str, local_lat: float, local_lon: float, app_settings_engine, logger):
        self.geoip_path = geoip_path
        self.local_lat = local_lat
        self.local_lon = local_lon
        self.app_settings_engine = app_settings_engine
        self.logger = logger
        self.reader = self._build_reader(geoip_path)

    def _build_reader(self, geoip_path: str):
        try:
            reader = database.Reader(geoip_path)
            self.logger.info("geoip_loaded path=%s", geoip_path)
            return reader
        except (FileNotFoundError, OSError) as exc:
            self.logger.warning("geoip_unavailable path=%s error=%s", geoip_path, exc)
            return None
        except GeoIP2Error as exc:
            self.logger.warning("geoip_init_error path=%s error=%s", geoip_path, exc)
            return None

    def lookup(self, ip: str):
        if not self.reader or not ip:
            return {"lat": self.local_lat, "lon": self.local_lon, "country": "??"}

        try:
            ip_addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"lat": self.local_lat, "lon": self.local_lon, "country": "??"}

        if self.app_settings_engine.is_local_ip(str(ip_addr)):
            return {"lat": self.local_lat, "lon": self.local_lon, "country": "LOCAL"}

        try:
            match = self.reader.city(ip)
            return {
                "lat": match.location.latitude or self.local_lat,
                "lon": match.location.longitude or self.local_lon,
                "country": match.country.iso_code or "??",
            }
        except AddressNotFoundError:
            return {"lat": self.local_lat, "lon": self.local_lon, "country": "??"}
        except (ValueError, GeoIP2Error, OSError) as exc:
            self.logger.debug("geoip_lookup_failed ip=%s error=%s", ip, exc)
            return {"lat": self.local_lat, "lon": self.local_lon, "country": "??"}
