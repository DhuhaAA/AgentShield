"""Bounded HTTP/1.1 transport for the exact locked Uvicorn version.

One request per connection avoids resetting header deadlines through keep-alive
or pipelined requests. These process-level bounds do not constrain proxy sockets
or the operating system's pending accept queue.
"""
from uvicorn.protocols.http.h11_impl import H11Protocol


class BoundedH11Protocol(H11Protocol):
    max_connections = 8
    header_seconds = 3.0

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.header_timer = None

    def connection_made(self, transport):
        if len(self.connections) >= self.max_connections:
            self.transport = transport
            transport.close()
            return
        super().connection_made(transport)
        self.header_timer = self.loop.call_later(self.header_seconds, transport.close)

    def cancel_header_timer(self):
        if self.header_timer is not None:
            self.header_timer.cancel()
            self.header_timer = None

    def handle_events(self):
        super().handle_events()
        if self.cycle is not None:
            self.cancel_header_timer()

    def on_response_complete(self):
        self.server_state.total_requests += 1
        self.cancel_header_timer()
        self.transport.close()

    def connection_lost(self, exc):
        self.cancel_header_timer()
        super().connection_lost(exc)
