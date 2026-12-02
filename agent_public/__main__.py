"""Local loopback by default; deployment requires explicit non-secret config."""
import os
from urllib.parse import urlsplit
import uvicorn
from agent_public.application import configured_app
from agent_public.protocol import BoundedH11Protocol
def main():
    production=os.environ.get('AGENTSHIELD_MODE')=='production'
    if production and not all(os.environ.get(k) for k in ('AGENTSHIELD_ALLOWED_HOSTS','AGENTSHIELD_ALLOWED_ORIGINS','PORT')):raise SystemExit('Explicit production host/origin/PORT required')
    if production and any(urlsplit(v).scheme!='https' for v in os.environ['AGENTSHIELD_ALLOWED_ORIGINS'].split(',')):raise SystemExit('Production HTTPS origins required')
    port=int(os.environ.get('PORT','8787'))
    uvicorn.run(configured_app(),host='0.0.0.0' if production else '127.0.0.1',port=port,workers=1,proxy_headers=False,access_log=False,log_level='critical',http=BoundedH11Protocol,ws='none',headers=[('Connection','close')],limit_concurrency=8,backlog=8,timeout_keep_alive=2,timeout_graceful_shutdown=5,server_header=False)
if __name__=='__main__':main()
