"""Real Mihomo proxy-provider refreshes, in Docker --network none with MIHOMO_BIN."""
import asyncio
import os
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from tempfile import TemporaryDirectory

import httpx
import pytest
import yaml

from awg_capabilities import mihomo_core
from tests.unit.subscription.test_gateway import STOCK_MIHOMO, material, request
from tests.unit.subscription.test_trusttunnel import tt_material


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get('MIHOMO_BIN'), reason='requires isolated Mihomo binary')
@pytest.mark.parametrize('tt_only', [False, True])
def test_mihomo_preserves_tt_provider_during_timeout(tt_only):
    # Keep both the real core's provider cache and its control socket private to this test.
    events = []
    failures = 0
    name = 'TT-initial'

    def stock(req):
        return httpx.Response(200, content=STOCK_MIHOMO, headers={
            'content-type': 'text/yaml',
            'profile-web-page-url': 'https://sub.example.com/api/sub/valid-token',
        })

    def controller(req):
        nonlocal failures
        if not req.url.path.endswith('/trusttunnel/material'):
            return httpx.Response(200, json={**material(), 'peers': []} if tt_only else material())
        if failures:
            failures -= 1
            raise httpx.ReadTimeout('test timeout', request=req)
        data = tt_material(native=False)
        if name is None:
            data['entries'] = []
        else:
            data['entries'][0]['name'] = name
        return httpx.Response(200, json=data)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            before = failures
            response = asyncio.run(request(stock, controller, headers=dict(self.headers), path=self.path))
            events.append((self.path, self.headers.get('X-AWG-Provider'),
                           mihomo_core(self.headers.get('User-Agent', '')), response.status_code, before - failures))
            self.send_response(response.status_code)
            self.send_header('Content-Type', response.headers.get('content-type', 'text/plain'))
            self.send_header('Content-Length', str(len(response.content)))
            self.end_headers()
            self.wfile.write(response.content)

        def log_message(self, *_):
            pass

    # Use the gateway-generated header and group membership. Only substitute the public URL.
    response = asyncio.run(request(stock, controller, headers={'user-agent': 'clash-verge/v2.4.2'}))
    config = yaml.safe_load(response.content)
    key = 'TrustTunnel' if tt_only else 'AmneziaWG'
    provider = config['proxy-providers'][key]
    path = '/api/sub/valid-token'
    expected = (path, 'mihomo-tt' if tt_only else 'mihomo', (1, 19, 36))
    route = '/providers/proxies/' + key
    with TemporaryDirectory(dir='/tmp') as home, HTTPServer(('127.0.0.1', 0), Handler) as server:
        provider['url'] = f'http://127.0.0.1:{server.server_port}{path}'
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            address = f'127.0.0.1:{sock.getsockname()[1]}'
        config.update({'external-controller': address, 'log-level': 'silent', 'rules': ['MATCH,select']})
        filename = os.path.join(home, 'config.yaml')
        with open(filename, 'w') as stream:
            yaml.safe_dump(config, stream)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        core = subprocess.Popen([os.environ['MIHOMO_BIN'], '-d', home, '-f', filename], cwd=home,
                                env={'HOME': home, 'TMPDIR': home}, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url='http://' + address, timeout=10, trust_env=False) as api:
                def names():
                    result = api.get(route).raise_for_status().json()
                    return {proxy['name'] for proxy in result['proxies']}

                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    assert core.poll() is None, 'Mihomo exited while loading provider'
                    try:
                        if name in names():
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(.1)
                else:
                    pytest.fail(f'provider startup failed, observed requests: {events}')
                assert events == [(*expected, 200, 0)]
                initial = names()
                assert initial == ({name} if tt_only else {'AWG', name})

                failures = 100
                name = 'TT-recovered'
                assert api.put(route).is_error
                assert events[-1][:4] == (*expected, 503)
                assert names() == initial

                failures = 0
                api.put(route).raise_for_status()
                assert events[-1] == (*expected, 200, 0)
                assert names() == (initial - {'TT-initial'}) | {name}

                # A single transient failure must be retried within one gateway GET.
                failures = 1
                name = 'TT-retried'
                count = len(events)
                api.put(route).raise_for_status()
                assert events[count:] == [(*expected, 200, 1)]
                assert names() == (initial - {'TT-initial'}) | {name}
                name = None
                api.put(route).raise_for_status()
                assert names() == ({'TrustTunnel unavailable'} if tt_only else {'AWG'})
                if tt_only:
                    assert api.get(route).json()['proxies'][0]['type'].lower() == 'reject'
        finally:
            core.terminate()
            try:
                core.wait(timeout=5)
            except subprocess.TimeoutExpired:
                core.kill()
                core.wait()
            server.shutdown()
            thread.join()
