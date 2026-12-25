import pytest
from awg_tui import __main__ as cli


@pytest.mark.parametrize('command', ['peers', 'tt-peers'])
async def test_cli_shows_usage_and_contact_without_credentials(command, monkeypatch, capsys):
    class API:
        async def items(self, name):
            if name == 'nodes':
                return [{'registration': {'node_id': 'n1', 'name': 'de-01'}}]
            if name == 'trusttunnel/profiles':
                return [{'id': 'p1', 'draft': {'name': 'Berlin'}}]
            assert name == ('peers' if command == 'peers' else 'trusttunnel/peers')
            return [dict(username='alice', user_id='u1', node_id='n1', profile_id='p1', present=True,
                         online=True, last_activity_at='2026-03-10T12:00:00Z', ipv4='10.1.0.2',
                         credential_username='private', rx_total=1024, tx_total=2048)]

        async def close(self):
            pass

    monkeypatch.setattr(cli, 'client', API)
    assert await cli.one_shot(command) == 0
    out = capsys.readouterr().out
    assert 'alice' in out and 'онлайн' in out and 'private' not in out
    assert '3.0 KiB ↑1.0 KiB ↓2.0 KiB' in out
    assert ('10.1.0.2' if command == 'peers' else 'Berlin / de-01') in out
