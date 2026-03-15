# AGENTS.md

## Objetivo del proyecto
Aplicación de monitoreo de tráfico de red con NetFlow v9 en tiempo real:
- Recolecta datagramas UDP NetFlow v9.
- Parsea flows y los enriquece con GeoIP.
- Emite eventos en vivo por Socket.IO.
- Persiste flows en SQLite para replay/timeline.
- UI web en `templates/index.html` (mapa + panel de eventos).

## Stack y componentes
- Backend: Python + Flask + Flask-SocketIO (`async_mode="threading"`).
- Parser: implementación propia en `netflow_v9.py`.
- Persistencia: SQLite en `network_logs.db` (`storage.py`).
- GeoIP: `geoip2` + base `geoip/GeoLite2-City.mmdb`.
- Frontend: HTML/CSS/JS vanilla + librerías CDN (D3 v3, TopoJSON, Datamaps, Socket.IO client).

Archivos clave:
- `app.py`: arranque, collector UDP/2056, APIs HTTP y emisión de eventos.
- `netflow_v9.py`: parser NetFlow v9 y caché de templates por exporter.
- `storage.py`: esquema/índices SQLite y consultas para replay.
- `templates/index.html`: UI live + replay.

## Cómo ejecutar localmente
1. Crear/activar entorno virtual (PowerShell):
   - `python -m venv .venv`
   - `.\.venv\Scripts\Activate.ps1`
2. Instalar dependencias mínimas:
   - `pip install flask flask-socketio geoip2`
3. Verificar que exista GeoIP:
   - `geoip/GeoLite2-City.mmdb`
4. Ejecutar:
   - `python app.py`
5. Abrir:
   - `http://localhost:5000`

## Validación manual (smoke test)
Con la app arriba:
1. `GET /api/timeline` devuelve JSON con `min`/`max` (pueden ser `null` sin datos).
2. `GET /api/flows?after_id=0&limit=10` responde lista JSON.
3. Si llegan flows NetFlow v9 al UDP/2056:
   - incrementa PPS,
   - aparecen entradas en UI,
   - crece `flow_logs` en SQLite.

## Convenciones de cambio
- Mantener cambios acotados al archivo/área necesaria.
- Preservar compatibilidad de payload entre backend y frontend. Campos críticos:
  - `src_ip`, `dst_ip`, `protocol`, `src_port`, `dst_port`,
  - `in_bytes`, `in_pkts`, `unix_secs`,
  - `src_lat`, `src_lon`, `dst_lat`, `dst_lon`,
  - `src_country`, `dst_country`.
- Si cambias esquema DB en `storage.py`, actualizar todas las rutas que leen/escriben y documentar migración.
- Evitar bloquear el loop de collector; trabajo pesado debe seguir fuera del hilo principal (ya hay `ThreadPoolExecutor`).
- No introducir frameworks front nuevos sin necesidad; la UI actual es JS vanilla.

## Riesgos y notas técnicas
- `obtener_geo()` usa `startswith` para "redes locales"; no es validación CIDR real.
- No hay suite de tests automatizados; priorizar pruebas manuales por endpoint/UI.
- Hay texto con mojibake en comentarios/cadenas en algunos archivos. Mantener codificación UTF-8 consistente al editar.

## Seguridad y datos sensibles
- No exponer ni modificar credenciales/rutas privadas de despliegue en `.vscode/sftp.json`.
- No versionar datos generados/locales:
  - `.venv/`
  - `network_logs.db`
  - archivos temporales/logs locales.
- Tratar `geoip/*.mmdb` como artefacto de datos (grande/licenciamiento), no como código.

## Alcance para futuros agentes
Cuando te pidan cambios en este repo:
1. Leer primero `app.py`, `storage.py`, `netflow_v9.py` y `templates/index.html`.
2. Confirmar impacto en pipeline completo: ingestión UDP -> parseo -> enrich -> DB/API -> UI.
3. Ejecutar al menos smoke test de endpoints y arranque web.
4. Reportar explícitamente qué no se pudo validar (por ejemplo, falta de tráfico NetFlow real).
