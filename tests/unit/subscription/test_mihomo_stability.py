"""Consecutive Mihomo updates with independent AWG and TrustTunnel availability."""
import httpx
import pytest
import yaml

from tests.unit.subscription.test_gateway import material, request, STOCK_MIHOMO
from tests.unit.subscription.test_trusttunnel import PASSWORD, tt_material

CORE = {'user-agent': 'clash.meta/v1.19.36'}
PROVIDER = {**CORE, 'x-awg-provider': 'mihomo'}
URL = 'https://sub.example.com/api/sub/valid-token'


def stock(req):
    assert 'x-awg-provider' not in req.headers
    return httpx.Response(200, content=STOCK_MIHOMO, headers={'profile-web-page-url': URL})


@pytest.mark.asyncio
@pytest.mark.parametrize('awg', ['empty', 'timeout'])
async def test_tt_only_app_gets_provider_without_inline_secrets(awg):
    def controller(req):
        if '/trusttunnel/' in req.url.path:
            return httpx.Response(200, json=tt_material(False))
        if awg == 'timeout':
            raise httpx.ReadTimeout('AWG unavailable')
        return httpx.Response(200, json={**material(), 'peers': []})

    app = await request(stock, controller, headers={'user-agent': 'FlClash/0.8.88'})
    config = yaml.safe_load(app.content)
    assert config['proxies'] == [{'name': 'stock', 'type': 'direct'}]
    assert config['proxy-groups'][0]['use'] == ['TrustTunnel']
    provider = config['proxy-providers']['TrustTunnel']
    assert provider['url'] == URL and 'password' not in app.text
    header = provider['header']['X-AWG-Provider'][0]
    for version, count in [('1.19.36', 1), ('1.19.31', 0)]:
        response = await request(stock, controller,
            headers={'user-agent': 'mihomo/' + version, 'x-awg-provider': header})
        assert len(yaml.safe_load(response.content)['proxies']) == count


@pytest.mark.asyncio
@pytest.mark.parametrize('headers', [CORE, PROVIDER])
async def test_mihomo_retry_keeps_both_protocols(headers):
    calls = []

    def controller(req):
        if '/trusttunnel/' in req.url.path:
            calls.append(1)
            if len(calls) == 1:
                return httpx.Response(503)
            return httpx.Response(200, json=tt_material(False))
        return httpx.Response(200, json=material())

    result = await request(stock, controller, headers=headers)
    proxies = yaml.safe_load(result.content)['proxies']
    assert [p['type'] for p in proxies][-2:] == ['wireguard', 'trusttunnel']
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_provider_failure_never_commits_partial_list_and_revocation_is_authoritative(caplog):
    def controller(req):
        if '/trusttunnel/' not in req.url.path:
            return httpx.Response(200, json=material())
        if state == 'down':
            raise httpx.ReadTimeout(PASSWORD)
        return httpx.Response(200, json=tt_material(False) if state == 'ready'
                              else {**tt_material(False), 'entries': []})

    for state in ('ready', 'down', 'ready', 'revoked'):
        result = await request(stock, controller, headers=PROVIDER)
        if state == 'down':
            assert result.status_code == 503 and not result.content
        else:
            assert result.status_code == 200
            assert len(yaml.safe_load(result.content)['proxies']) == (2 if state == 'ready' else 1)
    assert PASSWORD not in caplog.text and 'valid-token' not in caplog.text


@pytest.mark.asyncio
async def test_inline_outage_preserves_stock_awg_and_allows_core_to_retry_tt():
    def controller(req):
        if '/trusttunnel/' in req.url.path:
            return httpx.Response(502)
        return httpx.Response(200, json=material())

    response = await request(stock, controller, headers=CORE)
    config = yaml.safe_load(response.content)
    assert [p['type'] for p in config['proxies']] == ['direct', 'wireguard']
    assert config['proxy-providers']['TrustTunnel']['url'] == URL
    assert config['proxy-groups'][0]['use'] == ['TrustTunnel']


@pytest.mark.asyncio
async def test_mixed_provider_preserves_tt_with_same_name_as_awg():
    def controller(req):
        if '/trusttunnel/' in req.url.path:
            data = tt_material(False)
            data['entries'][0]['name'] = 'AWG'
            return httpx.Response(200, json=data)
        return httpx.Response(200, json=material())

    result = await request(stock, controller, headers=PROVIDER)
    proxies = yaml.safe_load(result.content)['proxies']
    assert [(p['type'], p['name']) for p in proxies] == [('wireguard', 'AWG'), ('trusttunnel', 'AWG (TT)')]
