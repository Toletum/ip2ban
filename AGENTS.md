# AGENTS.md — Guía para Agentes de Codificación (Ip2Ban)

Este documento define la arquitectura, requisitos, entorno y convenciones para desarrollar el servicio **Ip2Ban**.

## 1. Propósito del Proyecto

**Ip2Ban** es un servicio HTTP desarrollado con **FastAPI** diseñado para funcionar como backend de `forward_auth` del proxy inverso **Caddy**.

Debe ser **totalmente compatible con WebSockets** (Caddy realiza el `forward_auth` sobre la petición HTTP inicial de *upgrade*, por lo que el endpoint debe responder rápido, sin consumir el body y devolviendo códigos de estado claros: `200 OK` para permitir o `401 Unauthorized` para bloquear/abortar).

### Funcionalidades Principales
1. **Comprobación en AbuseIPDB (`https://api.abuseipdb.com/api/v2/check`)**:
   - Se ejecuta por defecto cuando no se solicita modo exclusivo de WhiteList.
   - Si la IP está marcada como abusiva (según umbral de confianza), devolver `401 Unauthorized`.
2. **Validación en WhiteList (MySQL)**:
   - Se activa cuando Caddy envía la cabecera `WhiteList: YES`.
   - Comprueba si la IP del cliente coincide con alguna entrada IP o rango CIDR almacenado en MySQL.
   - Si está en la WhiteList, devolver `200 OK`; en caso contrario, devolver `401 Unauthorized`.

---

## 2. Integración con Caddyfile

El endpoint expuesto debe ser **`/ip2ban`** escuchando en el puerto **`8084`**.

### Modo IP Abuse
```caddyfile
forward_auth http://127.0.0.1:8084 {
    uri /ip2ban
    header_up Host {host}
    @error status 401
    handle_response @error {
        abort
    }
}
```

### Modo WhiteList
```caddyfile
forward_auth http://127.0.0.1:8084 {
    uri /ip2ban
    header_up Host {host}
    header_up WhiteList YES
    @error status 401
    handle_response @error {
        abort
    }
}
```

### Obtención de la IP del cliente
- Extraer la IP real desde las cabeceras enviadas por Caddy (priorizando `X-Forwarded-For` —primer elemento— o `X-Real-Ip`), con fallback a `request.client.host`.

---

## 3. Configuración y Variables de Entorno

El proyecto utiliza el fichero `.env_toletum` para cargar la configuración (nunca subir credenciales reales al repositorio):

```env
ABUSE_KEY="XXXXXXXXXXX"

MYSQL_DATABASE='mayordomo'
MYSQL_HOST='db'
MYSQL_PASSWORD='XXXX'
MYSQL_PORT='3306'
MYSQL_USER='mayordomo'
```

---

## 4. Base de Datos y Modelo (SQLAlchemy)

Usar **SQLAlchemy** para conectar con MySQL. El modelo obligatorio para la tabla de WhiteList es:

```python
from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class IpAddress(Base):
    """
    SQLAlchemy Model for the 'ipaddress' table.
    Reflects the schema: ID, ip (CIDR), description.
    """
    __tablename__ = 'ipaddress'

    # Primary Key
    ID = Column(Integer, primary_key=True)
    # Stores the IP/CIDR string (e.g., '192.168.1.0/24' or '10.0.0.1')
    ip = Column(String(255), nullable=True)
    description = Column(String(255), nullable=True)
```

- Utilizar el módulo estándar `ipaddress` de Python (`ip_address` / `ip_network(..., strict=False)`) para evaluar coincidencias tanto de IPs individuales como de rangos CIDR.
- Ignorar filas con `ip` nulo o con formato inválido registrando un *warning* en los logs.

---

## 5. Stack Tecnológico y Dependencias

- **Python 3.11+** con entorno virtual local en `.venv`.
- **FastAPI** + **Uvicorn** (servidor ASGI).
- **SQLAlchemy** + driver MySQL (ej. `pymysql` o `cryptography` si es necesario para MySQL 8+).
- **httpx** (cliente HTTP asíncrono para consultar la API de AbuseIPDB).
- **cachetools** (usar `TTLCache` para cachear en memoria las respuestas de AbuseIPDB y/o la lista blanca de MySQL y reducir latencia/cuota de API).
- **python-dotenv** (para cargar `.env_toletum`).

---

## 6. Entorno de Desarrollo Local y Contenedores (Podman)

### Entorno Virtual Python
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### MySQL de Pruebas con Podman
Levantar una instancia local de MySQL compatible con las variables de `.env_toletum` para pruebas:
```bash
podman run -d --name ip2ban-mysql \
  -e MYSQL_ROOT_PASSWORD=rootpass \
  -e MYSQL_DATABASE=mayordomo \
  -e MYSQL_USER=mayordomo \
  -e MYSQL_PASSWORD=XXXX \
  -p 3306:3306 \
  docker.io/library/mysql:8.0
```
*Nota: En local fuera de la red de contenedores, usar `MYSQL_HOST=127.0.0.1` o crear una red de Podman para que el contenedor de la app resuelva `db`.*

### Dockerfile y Ejecución del Servicio con Podman
- El repositorio debe incluir un **`Dockerfile`** que:
  1. Use una imagen ligera de Python (`python:3.12-slim`).
  2. Instale las dependencias de `requirements.txt`.
  3. Exponga el puerto **`8084`**.
  4. Arranque FastAPI con `uvicorn` escuchando en `0.0.0.0:8084`.

Construcción y ejecución con Podman:
```bash
podman build -t ip2ban:latest .
podman run -d --name ip2ban \
  --env-file .env_toletum \
  -p 8084:8084 \
  ip2ban:latest
```

---

## 7. Directrices de Codificación para el Agente

1. **Rendimiento y WebSockets**: El endpoint `/ip2ban` debe ser asíncrono (`async def`), no bloquear el event loop y no leer el cuerpo (`body`) de la petición entrante.
2. **Caché**: Cachear con `cachetools.TTLCache` tanto las consultas a AbuseIPDB (para no agotar la cuota diaria de la API) como los resultados de la WhiteList si procede.
3. **Resiliencia**: Si la API de AbuseIPDB devuelve un error o timeout, definir un comportamiento seguro (loggear el error y evitar caídas del servicio).
4. **Logs claros**: Registrar en cada petición evaluada la IP detectada, el modo (`AbuseIPDB` o `WhiteList`), si fue acierto de caché (`HIT`/`MISS`) y la decisión final (`200` / `401`).
5. **Gestión de secretos**: Nunca hardcodear `ABUSE_KEY` ni credenciales de MySQL en el código fuente.
