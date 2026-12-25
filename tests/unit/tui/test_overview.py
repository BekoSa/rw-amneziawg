import pytest
from textual.app import App
from textual.widgets import Static

from awg_tui.overview import Overview


class Dashboard(App):
    def compose(self):
        yield Overview()


@pytest.mark.parametrize('width', [48, 120])
async def test_snapshot_transitions_and_priority(width):
    async with Dashboard().run_test(size=(width, 24)) as pilot:
        overview = pilot.app.query_one(Overview)
        data = dict(nodes=[], profiles=[], peers=[], errors=[])
        overview.show_snapshot(data)
        assert 'Добавьте первую ноду' in str(overview.query_one('#overview-hint', Static).render())

        data['nodes'] = [
            dict(registration=dict(name=f'node-{i}'), online=True, deployments=[dict(state='READY')])
            for i in range(7)
        ]
        data['nodes'].append(dict(registration=dict(name='[blue]remote'), online=False, deployments=[]))
        data['peers'] = [dict(user_id='u', present=True, rx_total='512', tx_total='512')] * 2
        data['errors'] = [dict(code='RECONCILE_FAILED')]
        overview.show_snapshot(data)
        await pilot.pause()
        summary = str(overview.query_one('#summary', Static).render())
        assert 'Ноды READY: 7 / 8' in summary
        assert 'Активные пользователи AWG: 1' in summary
        assert '2.0 KiB' in summary
        listing = str(overview.query_one('#overview-nodes', Static).render())
        assert listing.index('[blue]remote') < listing.index('node-0')
        assert 'нет связи' in listing and 'Ещё 2' in listing
        assert 'RECONCILE_FAILED' in str(overview.query_one('#overview-log', Static).render())
        assert overview.max_scroll_x == 0
