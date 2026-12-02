"""Exercise the locked Uvicorn HTTP parser and transport without real sockets."""
import asyncio,unittest
from uvicorn import Config
from uvicorn.server import ServerState
from agent_public.protocol import BoundedH11Protocol


class Transport:
    def __init__(self):self.closed=False;self.output=bytearray()
    def get_extra_info(self,name):return {'sockname':('127.0.0.1',10000),'peername':('127.0.0.1',20000)}.get(name)
    def close(self):self.closed=True
    def is_closing(self):return self.closed
    def write(self,data):self.output.extend(data)
    def pause_reading(self):pass
    def resume_reading(self):pass


class Protocol(unittest.IsolatedAsyncioTestCase):
    async def make(self,delay=0):
        self.calls=0
        async def app(scope,receive,send):
            self.calls+=1
            if delay:await asyncio.sleep(delay)
            await send({'type':'http.response.start','status':204,'headers':[]})
            await send({'type':'http.response.body','body':b''})
        state=ServerState()
        config=Config(app,http=BoundedH11Protocol,ws='none',proxy_headers=False,access_log=False,log_level='critical',headers=[('Connection','close')])
        p=BoundedH11Protocol(config,state,{})
        p.header_seconds=.03
        return p,state,Transport()

    async def finish(self,p,state):
        p.connection_lost(None)
        if state.tasks:await asyncio.gather(*list(state.tasks))

    async def test_idle_header_deadline(self):
        p,state,t=await self.make();p.connection_made(t)
        await asyncio.sleep(.05)
        self.assertTrue(t.closed);self.assertEqual(self.calls,0)
        await self.finish(p,state)

    async def test_trickle_does_not_reset_deadline(self):
        p,state,t=await self.make();p.connection_made(t)
        p.data_received(b'GET / HTTP/1.1\r\nHost: demo.example\r\nX-Test: ')
        for _ in range(4):
            await asyncio.sleep(.01)
            if not t.closed:p.data_received(b'a')
        self.assertTrue(t.closed);self.assertEqual(self.calls,0)
        await self.finish(p,state)

    async def test_excess_connection_refused_before_tracking(self):
        p,state,t=await self.make();state.connections.update(object() for _ in range(8))
        p.connection_made(t)
        self.assertTrue(t.closed);self.assertEqual(len(state.connections),8);self.assertIsNone(p.header_timer)
        await self.finish(p,state)

    async def test_one_response_closes_and_drops_pipelining(self):
        p,state,t=await self.make();p.connection_made(t)
        p.data_received(b'GET / HTTP/1.1\r\nHost: demo.example\r\n\r\n'*2)
        await asyncio.sleep(.02)
        self.assertTrue(t.closed);self.assertEqual(self.calls,1);self.assertEqual(state.total_requests,1)
        self.assertEqual(bytes(t.output).count(b'HTTP/1.1 204'),1)
        self.assertIsNone(p.header_timer)
        await self.finish(p,state)

    async def test_parsed_headers_cancel_header_timer(self):
        p,state,t=await self.make(delay=.06);p.connection_made(t)
        p.data_received(b'GET / HTTP/1.1\r\nHost: demo.example\r\n\r\n')
        await asyncio.sleep(.04)
        self.assertFalse(t.closed);self.assertIsNone(p.header_timer)
        await asyncio.sleep(.04)
        self.assertTrue(t.closed);self.assertEqual(state.total_requests,1)
        await self.finish(p,state)


if __name__=='__main__':unittest.main()
