"""Read-only AWG dashboard based on the last complete Controller snapshot."""
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static


def human_bytes(value) -> str:
    if value is None:
        return "—"
    size = float(value or 0)
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if size < 1024 or unit == 'TiB':
            return f'{size:.0f} {unit}' if unit == 'B' else f'{size:.1f} {unit}'
        size /= 1024
    return '0 B'


def online_state(peer: dict) -> str:
    return {True: 'онлайн', False: 'офлайн', None: 'нет данных'}[peer.get('online')]


def peer_traffic(peer: dict) -> tuple[str, str, str]:
    upload, download = peer.get('rx_total'), peer.get('tx_total')
    total = int(upload) + int(download) if None not in (upload, download) else None
    return human_bytes(total), human_bytes(upload), human_bytes(download)


def node_status(node: dict) -> tuple[str, str]:
    """Group unavailable nodes ahead of unconfigured and ready ones."""
    if not node['registration'].get('enabled', True):
        return 'idle', 'отключена'
    if not node['online']:
        return 'issue', 'нет связи с Agent'
    deployments = node['deployments']
    if not deployments:
        return 'idle', 'нет данных AWG'
    pending = [d for d in deployments if d['state'] != 'READY']
    if pending:
        failed = next((d for d in pending if d.get('error')), pending[0])
        code = (failed.get('error') or {}).get('code')
        detail = f' · {code}' if code else ''
        return 'issue', f'{failed["state"]}{detail} · не готовы {len(pending)} из {len(deployments)}'
    return 'ready', f'READY · профилей {len(deployments)}'


class Overview(VerticalScroll):
    DEFAULT_CSS = """
    Overview { padding: 0 1; }
    Overview > Static { height: auto; }
    Overview #summary {
        border: round $primary;
        background: $surface;
        padding: 0 1;
    }
    Overview #overview-hint {
        border-left: thick $accent;
        padding: 0 1;
        margin: 1 0;
    }
    Overview #overview-nodes { padding: 0 2; }
    Overview #overview-log { padding: 0 2; margin-top: 1; color: $text-muted; }
    """

    def compose(self) -> ComposeResult:
        yield Static('Загрузка…', id='summary')
        yield Static(id='overview-hint', markup=False)
        yield Static(id='overview-nodes')
        yield Static(id='overview-log', markup=False)

    def show_snapshot(self, data: dict) -> None:
        nodes, profiles, peers, errors = (data[key] for key in ('nodes', 'profiles', 'peers', 'errors'))
        groups = {'issue': [], 'idle': [], 'ready': []}
        for node in nodes:
            group, status = node_status(node)
            groups[group].append((node['registration']['name'], status))
        active = {p['user_id'] for p in peers if p['present'] and not p.get('user_deleted')}
        online = {p['user_id'] for p in peers if p.get('online')}
        unknown = sum(p.get('online') is None for p in peers)
        measured = [p for p in peers if p.get('rx_total') is not None and p.get('tx_total') is not None]
        traffic = peer_traffic({
            key: sum(int(p[key]) for p in measured) for key in ('rx_total', 'tx_total')
        } if measured or not peers else {})
        coverage = f' · по {len(measured)} из {len(peers)}' if len(measured) < len(peers) else ''
        summary = self.query_one('#summary', Static)
        summary.border_title = ' AmneziaWG '
        summary.update(Text.assemble(
            'Ноды READY: ', (f'{len(groups["ready"])} / {len(nodes)}', 'bold'),
            '    Профили: ', (str(len(profiles)), 'bold'),
            '    Активные пользователи AWG: ', (str(len(active)), 'bold'),
            '\nОнлайн: ', (str(len(online)) if online or not unknown else '—', 'bold'),
            f'    Подключений без данных о связи: {unknown}' if unknown else '',
            '\nТрафик AWG: ', (traffic[0], 'bold'),
            f'    ↑ {traffic[1]}    ↓ {traffic[2]}{coverage}',
        ))
        if not nodes:
            hint = 'Добавьте первую ноду во вкладке «Ноды» клавишей n.'
        elif groups['issue']:
            hint = 'Проверьте соединение и состояние развёртываний во вкладке «Ноды».'
        elif not profiles:
            hint = 'Во вкладке «Профили» нажмите n, выберите ноду и настройте доступ.'
        elif not any(p.get('active') for p in profiles):
            hint = 'Откройте профиль клавишей e во вкладке «Профили», проверьте и примените его.'
        elif not active:
            hint = 'Проверьте состав Internal Squads в Remnawave и запустите синхронизацию клавишей s.'
        else:
            hint = 'Вкладка «Пользователи» показывает адреса, время handshake и трафик каждого подключения.'
        self.query_one('#overview-hint', Static).update(hint)

        listing = Text('Ноды AWG' if nodes else 'Нод пока нет', style='bold')
        shown = 0
        for group, color in [('issue', 'red'), ('idle', 'yellow'), ('ready', 'green')]:
            for name, status in groups[group][:6 - shown]:
                listing.append('\n● ', style=color)
                listing.append(name)
                listing.append(f'  {status}', style=f'not bold {color}')
                shown += 1
        if shown < len(nodes):
            listing.append(f'\nЕщё {len(nodes) - shown} во вкладке «Ноды»', style='dim')
        self.query_one('#overview-nodes', Static).update(listing)
        log = 'Журнал ошибок пуст'
        if errors:
            log = f'Записей во вкладке «Ошибки»: {len(errors)} · последняя: {errors[0]["code"]}'
        self.query_one('#overview-log', Static).update(log)
