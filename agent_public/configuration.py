"""Exact host/origin configuration shared by the launcher and ASGI application."""
from dataclasses import dataclass
import os
import re
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Settings:
    mode: str
    host: str
    port: int
    hosts: tuple[str, ...]
    origins: tuple[str, ...]


def load_settings(environ=None):
    env = os.environ if environ is None else environ
    render = env.get('RENDER', '').strip().lower() == 'true'
    production = render or env.get('AGENTSHIELD_MODE') == 'production'
    raw_port = env.get('PORT', '10000' if render else '8787')
    if not raw_port.isascii() or not raw_port.isdecimal() or not 1 <= int(raw_port) <= 65535:
        raise ValueError('PORT must be an integer from 1 to 65535')
    port = int(raw_port)

    def values(key):
        raw = env.get(key, '')
        if not raw.strip():
            return ()
        items = tuple(item.strip() for item in raw.split(','))
        if any(not item for item in items):
            raise ValueError('Host/origin lists must not contain empty entries')
        return items

    hosts = values('AGENTSHIELD_ALLOWED_HOSTS')
    origins = values('AGENTSHIELD_ALLOWED_ORIGINS')
    if render:
        hostname = env.get('RENDER_EXTERNAL_HOSTNAME', '').strip()
        origin = env.get('RENDER_EXTERNAL_URL', '').strip()
        if not hostname and origin:
            hostname = urlsplit(origin).netloc
        if not origin and hostname:
            origin = 'https://' + hostname
        if (not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', hostname)
                or origin != 'https://' + hostname):
            raise ValueError('Render requires an exact external hostname and matching HTTPS URL')
        # Platform values always work, even when older manual settings remain.
        # Explicit additional domains still pass create_app's exact validation.
        hosts = tuple(dict.fromkeys((*hosts, hostname)))
        origins = tuple(dict.fromkeys((*origins, origin)))
    elif production:
        if not hosts or not origins or not env.get('PORT'):
            raise ValueError('Explicit production host/origin/PORT required')
    else:
        hosts = hosts or (f'127.0.0.1:{port}',)
        origins = origins or (f'http://127.0.0.1:{port}',)
    if production and any(urlsplit(origin).scheme != 'https' for origin in origins):
        raise ValueError('Production HTTPS origins required')
    return Settings('render' if render else 'production' if production else 'local',
                    '0.0.0.0' if production else '127.0.0.1', port, hosts, origins)
