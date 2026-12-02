"""Loopback locally; automatically use Render's public web-service binding."""
import sys
import uvicorn
from agent_public.application import configured_app
from agent_public.configuration import load_settings
from agent_public.protocol import BoundedH11Protocol


def main():
    try:
        settings = load_settings()
        app = configured_app(settings)
    except ValueError:
        raise SystemExit('AgentShield startup configuration error: check PORT and exact host/HTTPS origin settings') from None
    print(f'AgentShield startup: mode={settings.mode} bind={settings.host} port={settings.port}',
          file=sys.stderr, flush=True)
    uvicorn.run(app,host=settings.host,port=settings.port,workers=1,proxy_headers=False,access_log=False,log_level='critical',http=BoundedH11Protocol,ws='none',headers=[('Connection','close')],limit_concurrency=8,backlog=8,timeout_keep_alive=2,timeout_graceful_shutdown=5,server_header=False)


if __name__=='__main__':main()
