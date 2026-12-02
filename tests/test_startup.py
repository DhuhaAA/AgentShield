"""Targeted configuration, launcher and actual HTTP startup checks."""
import asyncio
import contextlib
import http.client
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from agent_public.__main__ import main
from agent_public.application import configured_app
from agent_public.configuration import load_settings
from agent_public.protocol import BoundedH11Protocol
from test_public import request

RENDER = {
    'RENDER': 'true',
    'RENDER_EXTERNAL_HOSTNAME': 'demo.onrender.com',
    'RENDER_EXTERNAL_URL': 'https://demo.onrender.com',
    'PORT': '10037',
}


class Configuration(unittest.TestCase):
    def test_local_defaults_and_assigned_port_stay_loopback(self):
        for env, port in (({}, 8787), ({'PORT': '9012'}, 9012),
                          ({**RENDER, 'RENDER': 'false'}, 10037)):
            with self.subTest(env=env):
                settings = load_settings(env)
                self.assertEqual((settings.mode, settings.host, settings.port),
                                 ('local', '127.0.0.1', port))
                self.assertEqual(settings.hosts, (f'127.0.0.1:{port}',))
                self.assertEqual(settings.origins, (f'http://127.0.0.1:{port}',))

    def test_render_needs_no_application_environment_variables(self):
        for extra in ({}, {'AGENTSHIELD_MODE': 'local'}):
            settings = load_settings({**RENDER, **extra})
            self.assertEqual((settings.mode, settings.host, settings.port),
                             ('render', '0.0.0.0', 10037))
            self.assertEqual(settings.hosts, ('demo.onrender.com',))
            self.assertEqual(settings.origins, ('https://demo.onrender.com',))

    def test_render_default_port_and_single_external_value(self):
        for absent in ('RENDER_EXTERNAL_HOSTNAME', 'RENDER_EXTERNAL_URL'):
            env = {k: v for k, v in RENDER.items() if k not in (absent, 'PORT')}
            settings = load_settings(env)
            self.assertEqual(settings.port, 10000)
            self.assertEqual(settings.hosts, ('demo.onrender.com',))
            self.assertEqual(settings.origins, ('https://demo.onrender.com',))

    def test_explicit_custom_domain_adds_to_platform_pair(self):
        env = {**RENDER, 'AGENTSHIELD_ALLOWED_HOSTS': 'custom.example',
               'AGENTSHIELD_ALLOWED_ORIGINS': 'https://custom.example'}
        settings = load_settings(env)
        self.assertEqual(set(settings.hosts), {'custom.example', 'demo.onrender.com'})
        self.assertEqual(set(settings.origins),
                         {'https://custom.example', 'https://demo.onrender.com'})
        configured_app(settings)

    def test_render_missing_or_invalid_external_values_fail_closed(self):
        changes = [
            {'RENDER_EXTERNAL_HOSTNAME': '', 'RENDER_EXTERNAL_URL': ''},
            {'RENDER_EXTERNAL_HOSTNAME': '*.onrender.com'},
            {'RENDER_EXTERNAL_URL': 'http://demo.onrender.com'},
            {'RENDER_EXTERNAL_URL': 'https://other.onrender.com'},
            {'RENDER_EXTERNAL_URL': 'https://demo.onrender.com/'},
            {'RENDER_EXTERNAL_URL': 'https://demo.onrender.com?x=1'},
            {'RENDER_EXTERNAL_URL': 'https://user@demo.onrender.com'},
            {'RENDER_EXTERNAL_URL': 'https://demo.onrender.com:443'},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                load_settings({**RENDER, **change})

    def test_invalid_ports_fail_closed(self):
        for port in ('', '0', '-1', '65536', 'not-a-port', ' 10000', '１２３'):
            with self.subTest(port=port), self.assertRaises(ValueError):
                load_settings({**RENDER, 'PORT': port})

    def test_explicit_production_still_requires_exact_https_settings(self):
        env = {'AGENTSHIELD_MODE': 'production', 'PORT': '9021',
               'AGENTSHIELD_ALLOWED_HOSTS': 'custom.example',
               'AGENTSHIELD_ALLOWED_ORIGINS': 'https://custom.example'}
        settings = load_settings(env)
        self.assertEqual((settings.mode, settings.host, settings.port),
                         ('production', '0.0.0.0', 9021))
        configured_app(settings)
        for key in ('PORT', 'AGENTSHIELD_ALLOWED_HOSTS', 'AGENTSHIELD_ALLOWED_ORIGINS'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                load_settings({k: v for k, v in env.items() if k != key})
        with self.assertRaises(ValueError):
            load_settings({**env, 'AGENTSHIELD_ALLOWED_ORIGINS': 'http://custom.example'})

    def test_explicit_wildcards_paths_and_bad_pairs_remain_rejected(self):
        for hosts, origins in (('*.example', 'https://custom.example'),
                               ('custom.example', 'https://custom.example/path'),
                               ('custom.example', 'https://wrong.example'),
                               ('custom.example,', 'https://custom.example')):
            with self.subTest(hosts=hosts, origins=origins), self.assertRaises(ValueError):
                configured_app(load_settings({**RENDER, 'AGENTSHIELD_ALLOWED_HOSTS': hosts,
                                             'AGENTSHIELD_ALLOWED_ORIGINS': origins}))


class Launcher(unittest.TestCase):
    def test_binding_logging_and_transport_protections(self):
        for env, mode, host, port in (({}, 'local', '127.0.0.1', 8787),
                                      (RENDER, 'render', '0.0.0.0', 10037)):
            output = io.StringIO()
            with self.subTest(mode=mode), patch.dict(os.environ, {**env, 'PRIVATE_VALUE': 'DO_NOT_LOG'}, clear=True), patch('agent_public.__main__.uvicorn.run') as run, contextlib.redirect_stderr(output):
                main()
            self.assertEqual(output.getvalue(),
                             f'AgentShield startup: mode={mode} bind={host} port={port}\n')
            self.assertEqual(run.call_args.kwargs, {
                'host': host, 'port': port, 'workers': 1, 'proxy_headers': False,
                'access_log': False, 'log_level': 'critical', 'http': BoundedH11Protocol,
                'ws': 'none', 'headers': [('Connection', 'close')],
                'limit_concurrency': 8, 'backlog': 8, 'timeout_keep_alive': 2,
                'timeout_graceful_shutdown': 5, 'server_header': False,
            })

    def test_configuration_failure_does_not_log_environment_values(self):
        with patch.dict(os.environ, {**RENDER, 'PORT': 'PRIVATE_VALUE'}, clear=True), patch('agent_public.__main__.uvicorn.run') as run:
            with self.assertRaises(SystemExit) as error:
                main()
            self.assertNotIn('PRIVATE_VALUE', str(error.exception))
            run.assert_not_called()


class ExactBoundary(unittest.IsolatedAsyncioTestCase):
    async def test_platform_health_and_origin_acceptance(self):
        with patch.dict(os.environ, RENDER, clear=True):
            app = configured_app()
        for path, method, raw, expected in (('/healthz', 'GET', None, 200),
                                           ('/api/analyze', 'POST', b'{', 400)):
            headers = [(b'host', b'demo.onrender.com'),
                       (b'content-type', b'application/json')]
            if method == 'POST':
                headers.append((b'origin', b'https://demo.onrender.com'))
            self.assertEqual((await request(app, path, method=method, raw=raw,
                                            headers=headers))[0], expected)

    async def test_wrong_host_origin_duplicates_and_forwarded_host_rejected(self):
        app = configured_app(load_settings(RENDER))
        cases = [
            [(b'host', b'demo.onrender.com.evil.example')],
            [(b'host', b'127.0.0.1:10037')],
            [(b'host', b'demo.onrender.com'), (b'origin', b'http://demo.onrender.com')],
            [(b'host', b'demo.onrender.com'), (b'origin', b'https://demo.onrender.com.evil.example')],
            [(b'host', b'demo.onrender.com'), (b'host', b'demo.onrender.com')],
            [(b'host', b'wrong.example'), (b'x-forwarded-host', b'demo.onrender.com')],
        ]
        for headers in cases:
            with self.subTest(headers=headers):
                self.assertEqual((await request(app, '/healthz', method='GET', headers=headers))[0], 403)


class LiveStartup(unittest.TestCase):
    def test_local_and_render_process_bind_and_serve_health(self):
        root = Path(__file__).resolve().parents[1]
        for render in (False, True):
            with self.subTest(render=render), socket.socket() as probe:
                probe.bind(('127.0.0.1', 0))
                port = probe.getsockname()[1]
                probe.close()
                env = {k: v for k, v in os.environ.items()
                       if not k.startswith(('AGENTSHIELD_', 'RENDER'))}
                env.update(PORT=str(port), PYTHONDONTWRITEBYTECODE='1')
                if render:
                    env.update({**RENDER, 'PORT': str(port)})
                host = 'demo.onrender.com' if render else f'127.0.0.1:{port}'
                with tempfile.TemporaryFile(mode='w+b') as logs:
                    process = subprocess.Popen([sys.executable, '-B', '-m', 'agent_public'],
                                               cwd=root, env=env, stdout=logs, stderr=logs)
                    try:
                        deadline = time.monotonic() + 8
                        while True:
                            self.assertIsNone(process.poll(), 'Server exited during startup')
                            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=.5)
                            try:
                                connection.request('GET', '/healthz', headers={'Host': host})
                                response = connection.getresponse()
                                self.assertEqual(response.status, 200)
                                self.assertIn(b'"status":"ready"', response.read())
                                break
                            except (OSError, http.client.HTTPException):
                                if time.monotonic() >= deadline:
                                    self.fail('Server did not become ready')
                                time.sleep(.05)
                            finally:
                                connection.close()
                    finally:
                        process.terminate()
                        try:
                            process.wait(timeout=7)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2)
                    logs.seek(0)
                    expected = (f'AgentShield startup: mode={"render" if render else "local"} '
                                f'bind={"0.0.0.0" if render else "127.0.0.1"} port={port}\n')
                    self.assertEqual(logs.read().decode(), expected)


if __name__ == '__main__':
    unittest.main()
