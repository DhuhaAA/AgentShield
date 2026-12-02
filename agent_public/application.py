"""Restricted stateless ASGI boundary. No local research server is imported."""
import asyncio,json,os,time
from collections import deque
from pathlib import Path
from urllib.parse import urlsplit
from starlette.applications import Starlette
from starlette.responses import JSONResponse,Response
from starlette.routing import Route
from agent_public.analyze import validate
from agent_public.process import WorkerPool,Busy,Deadline,WorkerFailure

HEADERS={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Cross-Origin-Resource-Policy':'same-origin','Permissions-Policy':'camera=(), microphone=(), geolocation=()','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"}
STATIC=Path(__file__).with_name('static')
ASSETS={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),'/app.css':('app.css','text/css; charset=utf-8'),'/public.css':('public.css','text/css; charset=utf-8'),'/chevron.svg':('chevron.svg','image/svg+xml'),'/research.json':('research.json','application/json'),'/privacy':('privacy.html','text/html; charset=utf-8'),'/security':('security.html','text/html; charset=utf-8')}

def unique(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise ValueError('duplicate')
        out[key]=value
    return out
def bounded_json(raw):
    depth=0;quoted=False;escaped=False
    for char in raw.decode('utf-8'):
        if quoted:
            if escaped:escaped=False
            elif char=='\\':escaped=True
            elif char=='"':quoted=False
        elif char=='"':quoted=True
        elif char in '[{':
            depth+=1
            if depth>8:raise ValueError('depth')
        elif char in ']}':depth-=1
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('number')))

def create_app(*,hosts,origins,pool=None,rate=60,clock=time.monotonic,window=60):
    hosts=frozenset(hosts);origins=frozenset(origins);pool=pool or WorkerPool()
    if not hosts or not origins or any('*' in x or '/' in x for x in hosts):raise ValueError('Explicit hosts required')
    for origin in origins:
        part=urlsplit(origin)
        local=part.hostname in ('127.0.0.1','localhost','[::1]','::1')
        if part.scheme not in (('http','https') if local else ('https',)) or part.netloc not in hosts or part.path or part.query or part.fragment or part.username:raise ValueError('Exact origins required')
    async def health(request):return JSONResponse({'status':'ready','edition':'native-keyword-only'})
    async def capabilities(request):return JSONResponse({'kind':'text','detectors':['keyword'],'variants':['content_only','content_authority'],'HTML':False,'models':False,'agent_actions':False,'demonstration_scope_only':True})
    async def analyze_request(request):
        try:
            raw=await request.body();data=validate(bounded_json(raw))
        except (ValueError,TypeError,UnicodeError,RecursionError):return JSONResponse({'error':'Invalid analysis request'},status_code=400)
        try:return JSONResponse(await pool.run(data))
        except Busy:return JSONResponse({'error':'Analysis busy; try again shortly'},status_code=503)
        except Deadline:return JSONResponse({'error':'Analysis deadline exceeded'},status_code=504)
        except WorkerFailure:return JSONResponse({'error':'Analysis unavailable'},status_code=503)
    async def asset(request):
        name,ctype=ASSETS[request.url.path]
        return Response((STATIC/name).read_bytes(),headers={'Content-Type':ctype})
    async def error(request,exc):return JSONResponse({'error':'Not found' if exc.status_code==404 else 'Request rejected'},status_code=exc.status_code)
    async def unavailable(request,exc):return JSONResponse({'error':'Service unavailable'},status_code=503)
    routes=[Route('/healthz',health),Route('/api/capabilities',capabilities),Route('/api/analyze',analyze_request,methods=['POST'])]+[Route(path,asset) for path in ASSETS]
    router=Starlette(debug=False,routes=routes,exception_handlers={404:error,405:error,Exception:unavailable})
    class Boundary:
        def __init__(self):self.inflight=0;self.times=deque();self.expiry=None
        def prune(self):
            self.expiry=None;now=clock()
            while self.times and now-self.times[0]>=window:self.times.popleft()
            if self.times:self.expiry=asyncio.get_running_loop().call_later(max(.001,window-(now-self.times[0])),self.prune)
        async def __call__(self,scope,receive,send):
            if scope['type']!='http':
                async def lifecycle_receive():
                    message=await receive()
                    if message['type']=='lifespan.shutdown' and self.expiry is not None:self.expiry.cancel();self.times.clear()
                    return message
                return await router(scope,lifecycle_receive,send)
            started=False
            async def guarded_send(message):
                nonlocal started
                if message['type']=='http.response.start':
                    started=True
                    message['headers']+= [(k.lower().encode(),v.encode()) for k,v in HEADERS.items()]
                await send(message)
            async def reject(status,message):return await JSONResponse({'error':message},status_code=status,headers=HEADERS)(scope,receive,send)
            headers=scope['headers'];values=lambda name:[v.decode('latin1') for k,v in headers if k==name]
            h=values(b'host');o=values(b'origin')
            if len(h)!=1 or h[0] not in hosts or len(o)>1 or (o and o[0] not in origins):return await reject(403,'Host or origin rejected')
            if scope.get('query_string'):return await reject(400,'Query parameters unsupported')
            if self.inflight>=8:return await reject(503,'Service busy')
            now=clock()
            while self.times and now-self.times[0]>=window:self.times.popleft()
            if scope['path']!='/healthz':
                if len(self.times)>=rate:return await reject(429,'Request rate exceeded')
                self.times.append(now)
                if self.expiry is None:self.expiry=asyncio.get_running_loop().call_later(window,self.prune)
            self.inflight+=1
            try:
                if scope['method']=='POST':
                    if scope['path']!='/api/analyze':return await reject(404,'Not found')
                    if len(o)!=1 or values(b'sec-fetch-site') not in ([],['same-origin']):return await reject(403,'Same-origin request required')
                    ct=values(b'content-type');enc=values(b'content-encoding');cl=values(b'content-length')
                    if len(ct)!=1 or ct[0].lower() not in ('application/json','application/json; charset=utf-8'):return await reject(415,'JSON content type required')
                    if enc or values(b'transfer-encoding') or len(cl)>1:return await reject(400,'Unsupported request encoding')
                    if cl and (len(cl[0])>8 or not cl[0].isascii() or not cl[0].isdigit()):return await reject(400,'Invalid request length')
                    if cl and int(cl[0])>131072:return await reject(413,'Request too large')
                    body=bytearray()
                    async def collect():
                        while True:
                            msg=await receive()
                            if msg['type']=='http.disconnect':raise ValueError('disconnect')
                            body.extend(msg.get('body',b''))
                            if len(body)>131072:raise OverflowError()
                            if not msg.get('more_body',False):break
                    try:await asyncio.wait_for(collect(),3)
                    except OverflowError:return await reject(413,'Request too large')
                    except (asyncio.TimeoutError,ValueError):return await reject(408,'Request unavailable')
                    if cl and len(body)!=int(cl[0]):return await reject(400,'Invalid request length')
                    async def replay():return {'type':'http.request','body':bytes(body),'more_body':False}
                    await router(scope,replay,guarded_send)
                else:await router(scope,receive,guarded_send)
            except Exception:
                if not started:return await reject(503,'Service unavailable')
            finally:self.inflight-=1
    return Boundary()

def configured_app():
    hosts=os.environ.get('AGENTSHIELD_ALLOWED_HOSTS','127.0.0.1:8787').split(',')
    origins=os.environ.get('AGENTSHIELD_ALLOWED_ORIGINS','http://127.0.0.1:8787').split(',')
    return create_app(hosts=hosts,origins=origins)
