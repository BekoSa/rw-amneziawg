"""Terminal UI against a fake Controller: rendering, Save → Validate → Apply, rotation, node bundles."""
import json
from uuid import UUID

import httpx
import pytest


class FakeController:
    def __init__(self):
        self.calls = []
        self.profiles = []
        self.data = {
            'nodes': [{'registration': {'node_id': '00000000-0000-4000-8000-000000000001', 'name': 'de-1',
                                        'management_url': 'https://de:8443', 'enabled': True},
                       'online': True, 'last_seen_at': None,
                       'deployments': [{'deployment_id': 'd1', 'state': 'READY', 'applied_revision': 3,
                                        'desired_revision': 3, 'listen_port': 51820}]}],
            'peers': [{'id': 'p1', 'user_id': 'u1', 'username': 'alice', 'present': True, 'user_status': 'ACTIVE',
                       'ipv4': '10.8.0.2', 'latest_handshake': None, 'rx_total': '1048576', 'tx_total': '2048'},
                      {'id': 'p2', 'user_id': 'u2', 'username': 'bob', 'present': False, 'user_status': 'DISABLED',
                       'ipv4': '10.8.0.3', 'latest_handshake': None, 'rx_total': '0', 'tx_total': '0'}],
            'errors': [], 'remnawave/squads': [{'uuid': 'a9204f4f-aa4a-4dab-9028-d4fabeaca43c', 'name': 'AWG', 'members': 2}]}

    def __call__(self, request: httpx.Request):
        path = request.url.path.removeprefix('/api/v1/')
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, path, body))
        assert request.headers['authorization'] == 'Bearer admin'
        if request.method == 'GET' and path == 'profiles':
            return httpx.Response(200, json={'items': self.profiles})
        if request.method == 'GET':
            return httpx.Response(200, json={'items': self.data[path]})
        if request.method == 'PUT':
            self.profiles = [{'id': body['profile_id'], 'draft': body, 'active': None, 'validated_digest': None}]
            return httpx.Response(200, json={'saved': True})
        if path.endswith('/validate'):
            return httpx.Response(200, json={'valid': True, 'draft_digest': 'a' * 64, 'results': [{'valid': True, 'issues': []}]})
        return httpx.Response(202, json={'accepted': True})


@pytest.fixture
def app():
    from awg_tui.api import ControllerAPI
    from awg_tui.app import AWGApp
    fake = FakeController()
    application = AWGApp(ControllerAPI('http://controller', 'admin', transport=httpx.MockTransport(fake)), refresh_seconds=3600)
    application.fake = fake
    return application


@pytest.mark.asyncio
async def test_overview_and_peer_states(app):
    from textual.widgets import DataTable, Static
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        summary = str(app.query_one('#summary', Static).render())
        assert 'Ноды READY: 1 / 1' in summary and 'Активные пользователи AWG: 1' in summary
        table = app.query_one('#peers-table', DataTable)
        rows = [table.get_row_at(i) for i in range(table.row_count)]
        assert str(rows[0][0]) == 'alice' and rows[0][6] == 'активен' and str(rows[0][7]) == '10.8.0.2'
        assert rows[0][4] == '1.0 MiB'
        assert rows[1][6] == 'отключён'


@pytest.mark.asyncio
async def test_profile_save_validate_apply_with_squad_and_generated_31(app):
    from textual.widgets import Button, Input, Select, SelectionList, TextArea
    async with app.run_test(size=(160, 60)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        screen = app.screen
        assert screen.query_one('#apply', Button).disabled and screen.query_one('#validate', Button).disabled
        assert 'HeaderProtectionKey' in screen.query_one('#parameters', TextArea).text, 'new profiles default to AWG 3.1'
        screen.query_one('#name', Input).value = 'DE · AWG'
        screen.query_one('#host', Input).value = 'de.example.com'
        screen.query_one('#node', Select).value = '00000000-0000-4000-8000-000000000001'
        screen.query_one('#squads', SelectionList).select('a9204f4f-aa4a-4dab-9028-d4fabeaca43c')
        for button in ('save', 'validate', 'apply'):
            screen.query_one(f'#{button}', Button).press()
            await pilot.pause()
        methods = [(m, p) for m, p, _ in app.fake.calls if m != 'GET']
        profile_id = app.fake.profiles[0]['id']
        assert methods == [('PUT', f'profiles/{profile_id}'), ('POST', f'profiles/{profile_id}/validate'),
                           ('POST', f'profiles/{profile_id}/apply')]
        saved = next(b for m, _, b in app.fake.calls if m == 'PUT')
        assert saved['protocol']['version'] == '3.1' and saved['access']['squad_ids'] == ['a9204f4f-aa4a-4dab-9028-d4fabeaca43c']
        assert isinstance(saved['protocol']['parameters']['Jc'], int)
        assert saved['protocol']['parameters']['I1'].startswith('<r 2><b 0x')
        assert saved['protocol']['parameters']['RandomTrailers'] == 'true'
        assert next(b for m, p, b in app.fake.calls if p.endswith('/apply')) == {'expected_digest': 'a' * 64}


@pytest.mark.asyncio
async def test_complete_adds_missing_31_defaults_and_keeps_keys(app):
    from textual.widgets import Button, TextArea
    from awg_tui.app import parse_parameters
    async with app.run_test(size=(160, 60)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        screen = app.screen
        area = screen.query_one('#parameters', TextArea)
        old = parse_parameters(area.text)
        for key in ('I1', 'ContentPaddingAddition', 'RandomTrailers', 'DisableCookies', 'RekeyAfterTime'):
            del old[key]
        area.text = '\n'.join(f'{k} = {v}' for k, v in old.items())
        screen.query_one('#complete', Button).press()
        await pilot.pause()
        completed = parse_parameters(area.text)
        assert {k: completed[k] for k in old} == old, 'keys, headers and paddings are kept'
        assert completed['RandomTrailers'] == 'true' and completed['I1'].startswith('<r 2>')
        assert completed['RekeyAfterTime'] == '100-120'


@pytest.mark.asyncio
async def test_rotate_key_for_selected_user(app):
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one('#tabs').active = 'peers'
        await pilot.pause()
        await pilot.press('k')
        await pilot.pause()
        assert not any('rotate' in path for _, path, _ in app.fake.calls)
        app.screen.query_one('#confirm').press()
        await pilot.pause()
        assert ('POST', 'users/u1/rotate-key', None) in app.fake.calls


def test_parameters_text_roundtrip():
    from awg_tui.app import format_parameters, parse_parameters
    values = {'Jc': 4, 'S1': 20, 'H1': '100-200', 'HeaderProtectionKey': 'a2V5', 'RandomTrailers': 'true'}
    assert parse_parameters(format_parameters(values) + '\n# comment\n') == values
    with pytest.raises(ValueError):
        parse_parameters('Jc = 1\nJc = 2')


def test_node_bundle_is_signed_by_extension_ca(tmp_path):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from awg_tui.pki import node_bundle, parse_bundle
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test CA')])
    now = datetime.now(timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(key, hashes.SHA256()))
    (tmp_path / 'ca.key').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
    (tmp_path / 'ca.crt').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    node = UUID('00000000-0000-4000-8000-0000000000bb')
    bundle = parse_bundle(node_bundle(tmp_path, '00000000-0000-4000-8000-000000000002', node, management_port=2525))
    assert bundle['management_port'] == 2525, 'the port chosen in the TUI travels with the key'
    cert = x509.load_pem_x509_certificate(bundle['cert'].encode())
    cert.verify_directly_issued_by(ca)
    assert cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) \
        == [f'{node}.agents.awg.internal']
    with pytest.raises(ValueError):
        parse_bundle('not-a-bundle')


def test_quit_closes_http_client_on_the_app_loop():
    # Regression: closing the client after App.run() returned raised "Event loop is closed".
    from awg_tui.api import ControllerAPI
    from awg_tui.app import AWGApp
    api = ControllerAPI('http://controller', 'admin', transport=httpx.MockTransport(FakeController()))
    async def quit_after_load(pilot):
        await pilot.pause()
        await pilot.press('q')
    AWGApp(api, refresh_seconds=3600).run(headless=True, auto_pilot=quit_after_load)
    assert api.http.is_closed



@pytest.mark.asyncio
async def test_register_already_installed_node_by_id(app):
    from textual.widgets import Button, Input
    async with app.run_test(size=(140, 44)) as pilot:
        await pilot.pause()
        app.query_one('#tabs').active = 'nodes'
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        screen = app.screen
        screen.query_one('#name', Input).value = 'de-2'
        screen.query_one('#address', Input).value = '203.0.113.5'
        screen.query_one('#node-id', Input).value = '00000000-0000-4000-8000-0000000000cc'
        screen.query_one('#register', Button).press()
        await pilot.pause()
        body = next(b for m, p, b in app.fake.calls if m == 'POST' and p == 'nodes')
        assert body['node_id'] == '00000000-0000-4000-8000-0000000000cc'
        assert body['management_url'] == 'https://203.0.113.5:8443'


def test_suggest_port_uses_node_ports_and_skips_taken():
    from awg_tui.app import suggest_port
    node = {'registration': {'node_id': 'n1'}, 'capabilities': {'listen_ports': [41000, 41001]}}
    taken = [{'id': 'other', 'draft': {'endpoint': {'port': 41000}, 'node_ids': ['n1']}}]
    assert suggest_port(node, taken, 'new') == 41001
    assert suggest_port(node, taken, 'other') == 41000, 'editing keeps its own port available'
    unrestricted = suggest_port({'registration': {'node_id': 'n2'}, 'capabilities': {}}, taken, None)
    assert 20000 <= unrestricted <= 59999


@pytest.mark.asyncio
async def test_new_profile_takes_the_port_published_by_the_node(app):
    from textual.widgets import Input
    app.fake.data['nodes'][0]['capabilities'] = {'agent_version': 't', 'listen_ports': [43210]}
    async with app.run_test(size=(160, 60)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        assert app.screen.query_one('#port', Input).value == '43210', 'single node: its published port'
        assert app.screen.query_one('#host', Input).value == 'de', 'and its registered address'



def test_init_pki_reissues_controller_certificate_for_a_new_controller_id(tmp_path, monkeypatch):
    import os
    from cryptography import x509
    from awg_tui import setup
    monkeypatch.setattr(os, 'fchown', lambda *a: None)  # tests run unprivileged
    ca, ctl = tmp_path / 'ca', tmp_path / 'ctl'
    ca.mkdir(); ctl.mkdir()
    def uris():
        cert = x509.load_pem_x509_certificate((ctl / 'controller.crt').read_bytes())
        return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.UniformResourceIdentifier)
    setup.init_pki(ca, ctl, '00000000-0000-4000-8000-000000000001', controller_uid=os.getuid())
    first_ca = (ca / 'ca.crt').read_bytes()
    setup.init_pki(ca, ctl, '00000000-0000-4000-8000-000000000002', controller_uid=os.getuid())
    assert uris() == ['spiffe://awg/controller/00000000-0000-4000-8000-000000000002']
    assert (ca / 'ca.crt').read_bytes() == first_ca, 'the CA (and every enrolled node) is kept'


@pytest.mark.asyncio
async def test_choosing_a_node_fills_endpoint_address_and_port(app):
    from textual.widgets import Input, Select
    app.fake.data['nodes'][0]['capabilities'] = {'agent_version': 't', 'listen_ports': [43210]}
    app.fake.data['nodes'].append({'registration': {'node_id': '00000000-0000-4000-8000-000000000002', 'name': 'nl-1',
                                                    'management_url': 'https://203.0.113.9:2525', 'enabled': True},
                                   'online': True, 'last_seen_at': None, 'deployments': [],
                                   'capabilities': {'agent_version': 't', 'listen_ports': [31337]}})
    async with app.run_test(size=(160, 60)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        screen = app.screen
        assert screen.query_one('#host', Input).value == '', 'two nodes: nothing chosen yet'
        screen.query_one('#node', Select).value = '00000000-0000-4000-8000-000000000002'
        await pilot.pause()
        assert screen.query_one('#host', Input).value == '203.0.113.9'
        assert screen.query_one('#port', Input).value == '31337'


@pytest.mark.parametrize('response', [
    httpx.Response(200, text='<html>secret</html>'),
    httpx.Response(302, headers={'location': '/login'}),
    httpx.Response(200, json={'items': None}),
    httpx.Response(200, json={'items': ['secret']}),
    httpx.Response(500, json={'reason': ['secret']}),
])
async def test_bad_controller_response_is_safe_api_error(response):
    from awg_tui.api import APIError, ControllerAPI
    api = ControllerAPI('http://controller', 'admin', transport=httpx.MockTransport(lambda request: response))
    try:
        with pytest.raises(APIError) as error:
            await api.items('peers')
        assert 'secret' not in str(error.value)
    finally:
        await api.close()


async def test_refresh_failure_keeps_rows_and_actions_in_sync(app):
    from awg_tui.api import APIError
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one('#tabs').active = 'peers'
        original = app.api.items

        async def fail_last(name):
            if name == 'errors':
                raise APIError('offline')
            return await original(name)

        app.api.items = fail_last
        app.fake.data['peers'] = []
        await app.load().wait()
        assert app.query_one('#peers-table').row_count == 2
        assert [peer['id'] for peer in app.data['peers']] == ['p1', 'p2']


async def test_refresh_preserves_selected_peer_when_counters_change(app):
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        table = app.query_one('#peers-table')
        table.move_cursor(row=1)
        app.fake.data['peers'][0]['rx_total'] = '4096'
        await app.load().wait()
        assert table.get_row_at(0)[4] == '4.0 KiB'
        assert table.cursor_row == 1


async def test_timer_does_not_cancel_slow_refresh(app):
    import asyncio
    app.refresh_seconds = 0.1
    original = app.api.items
    calls = []
    release = asyncio.Event()

    async def slow_items(name):
        calls.append(name)
        await release.wait()
        return await original(name)

    app.api.items = slow_items
    async with app.run_test(size=(140, 40)) as pilot:
        try:
            await pilot.pause(0.35)
            assert sorted(calls) == sorted(app.data)
        finally:
            release.set()
        await pilot.pause()
        assert app.query_one('#peers-table').row_count == 2


async def test_slow_squads_does_not_block_navigation_or_open_stale_dialog(app):
    import asyncio
    started, release = asyncio.Event(), asyncio.Event()

    async def slow_squads():
        started.set()
        await release.wait()
        return []

    app.api.squads = slow_squads
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        try:
            await asyncio.wait_for(app.action_new(), 1)
            await asyncio.wait_for(started.wait(), 1)
            app.query_one('#tabs').active = 'nodes'
        finally:
            release.set()
        await pilot.pause()
        assert app.screen is app.default_screen


async def test_empty_squads_save_shows_error_instead_of_crash(app):
    app.fake.data['remnawave/squads'] = []
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        app.screen.query_one('#save').press()
        await pilot.pause()
        assert 'Не сохранено' in str(app.screen.query_one('#status').render())
        assert not app.fake.profiles


@pytest.mark.parametrize('version', ['1.0', 'old-2'])
async def test_edit_legacy_profile_with_removed_node(app, version):
    from textual.widgets import Select
    app.fake.profiles = [{'id': 'legacy', 'draft': {'name': '[bold]Legacy[/]', 'profile_id': 'legacy',
        'protocol': {'version': version, 'parameters': {}}, 'endpoint': {'host': 'old', 'port': 41000},
        'network': {'ipv4_pool': '10.8.0.0/24'}, 'access': {'squad_ids': []}, 'node_ids': ['removed']}}]
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.query_one('#tabs').active = 'profiles'
        await pilot.pause()
        await pilot.press('e')
        await pilot.pause()
        screen = app.screen
        assert screen.query_one('#version').value == version
        assert '[bold]Legacy[/]' in str(screen.query_one('.title').render())
        assert screen.query_one('#node').value is Select.NULL
        assert screen.query_one('#validate').disabled


async def test_repeated_save_submits_once_during_slow_request(app):
    import asyncio
    started, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def slow_save(draft):
        calls.append(draft)
        started.set()
        await release.wait()

    app.api.save_profile = slow_save
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        screen = app.screen
        save = screen.query_one('#save')
        save.press()
        try:
            await asyncio.wait_for(started.wait(), 1)
            save.press()
            assert save.disabled
        finally:
            release.set()
        await pilot.pause()
        assert len(calls) == 1
        assert not save.disabled


async def test_slow_apply_locks_form_and_cannot_be_submitted_twice(app):
    import asyncio
    started, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def slow_apply(profile_id, digest):
        calls.append((profile_id, digest))
        started.set()
        await release.wait()

    app.api.apply_profile = slow_apply
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        await pilot.press('n')
        await pilot.pause()
        screen = app.screen
        for button in ('save', 'validate'):
            screen.query_one('#' + button).press()
            await pilot.pause()
        apply = screen.query_one('#apply')
        apply.press()
        try:
            await asyncio.wait_for(started.wait(), 1)
            apply.press()
            assert screen.query_one('.form').disabled
        finally:
            release.set()
        await pilot.pause()
        assert len(calls) == 1
        assert app.screen is app.default_screen


async def test_peer_search_and_cancel_rotation(app):
    app.fake.data['peers'][1]['node_id'] = app.fake.data['nodes'][0]['registration']['node_id']
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        app.query_one('#tabs').active = 'peers'
        await pilot.pause()
        await pilot.press('slash', 'd', 'e', 'minus', '1', 'enter')
        table = app.query_one('#peers-table')
        assert table.has_focus and table.row_count == 1
        assert str(table.get_row_at(0)[0]) == 'bob'
        await pilot.press('k')
        await pilot.pause()
        assert 'u2' in str(app.screen.query_one('#identity').render())
        await pilot.press('escape')
        await pilot.pause()
        assert app.screen is app.default_screen
        assert not any('rotate' in path for _, path, _ in app.fake.calls)
        await pilot.press('escape')
        assert table.row_count == 2
        assert table.cursor_row == 1


async def test_node_selection_follows_id_and_status_recovers(app):
    from awg_tui.api import APIError
    app.fake.data['nodes'].append(dict(registration=dict(name='east', node_id='n2'), online=False, deployments=[]))
    async with app.run_test(size=(90, 26)) as pilot:
        await pilot.pause()
        table = app.query_one('#nodes-table')
        table.move_cursor(row=1)
        original = app.api.items

        async def offline(name):
            raise APIError('offline')

        app.api.items = offline
        await app.load().wait()
        status = app.query_one('#connection')
        assert status.has_class('stale') and 'Данные на' in str(status.render())
        app.api.items = original
        app.fake.data['nodes'].reverse()
        await app.load().wait()
        assert not status.has_class('stale')
        assert table.cursor_row == 0 and str(table.get_row_at(0)[0]) == 'east'


async def test_live_stats_filter_and_controller_failure(app):
    from awg_tui.api import APIError
    from awg_tui.app import when

    stamp = '2026-04-04T20:00:00Z'
    app.fake.data['peers'][0].update(online=True, last_activity_at=stamp, rx_total='1024', tx_total='2048')
    app.fake.data['peers'][1].update(online=False, rx_total=None, tx_total=None)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        app.query_one('#tabs').active = 'peers'
        await pilot.pause()
        table = app.query_one('#peers-table')
        assert table.get_row_at(0)[1:6] == ['онлайн', when(stamp), '3.0 KiB', '1.0 KiB', '2.0 KiB']
        assert table.get_row_at(1)[1:6] == ['офлайн', '—', '—', '—', '—']
        search = app.query_one('#peer-filter')
        search.value = 'Онлайн'
        await pilot.pause()
        assert table.row_count == 1
        original = app.api.items

        async def offline(name):
            raise APIError('offline')

        app.api.items = offline
        await app.load().wait()
        assert table.row_count == 0
        search.value = 'нет данных'
        await pilot.pause()
        assert table.row_count == 2 and table.get_row_at(0)[3] == '3.0 KiB'
        app.api.items = original
        await app.load().wait()
        assert table.row_count == 0
