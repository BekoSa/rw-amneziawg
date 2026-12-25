"""Textual terminal UI: nodes, profiles (Save → Validate → Apply), users/peers, errors."""
from __future__ import annotations

import asyncio
import os
import secrets
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (Button, DataTable, Footer, Header, Input, Label, Select, SelectionList, Static,
                             TabbedContent, TabPane, TextArea)

from awg_config import VERSIONS, random_parameters

from .api import APIError, ControllerAPI
from .editor import ProfileEditor
from .overview import Overview, online_state, peer_traffic
from .rotation import RotationScreen
from .pki import node_bundle
from .resources import NodeResourcesScreen
from .trusttunnel import TrustTunnelExportScreen, TrustTunnelProfileScreen

NUMERIC = {'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4'}
STATES = {'DISABLED': 'отключён', 'LIMITED': 'лимит трафика', 'EXPIRED': 'истёк срок'}


def peer_state(peer: dict) -> str:
    if peer.get('user_deleted'):
        return 'удаляется с ноды'
    if peer.get('present'):
        return 'активен'
    return STATES.get(peer.get('user_status'), 'нет доступа к профилю')


def node_names(nodes):
    return {n['registration']['node_id']: n['registration']['name'] for n in nodes}


def selected_key(table: DataTable):
    return table.coordinate_to_cell_key(table.cursor_coordinate).row_key if table.row_count else None


def restore_selection(table: DataTable, key):
    if key in table.rows:
        table.move_cursor(row=table.get_row_index(key))


def when(value) -> str:
    if not value:
        return '—'
    try:
        return datetime.fromisoformat(str(value)).astimezone().strftime('%d.%m %H:%M:%S')
    except ValueError:
        return str(value)


def suggest_port(node: dict | None, profiles: list[dict], profile_id: str | None) -> int:
    """A UDP port for a profile: a free one among the ports the node publishes, else a random high port."""
    node_id = (node or {}).get('registration', {}).get('node_id')
    used = {item['draft']['endpoint']['port'] for item in profiles
            if item['id'] != profile_id and node_id in item['draft'].get('node_ids', [])}
    published = ((node or {}).get('capabilities') or {}).get('listen_ports') or []
    if published:
        return next((port for port in published if port not in used), published[0])
    rng = secrets.SystemRandom()
    return next(port for port in iter(lambda: rng.randint(20000, 59999), None) if port not in used)


def node_host(node: dict | None) -> str:
    """The address the node was registered with: usually also the one clients connect to."""
    try:
        return urlsplit((node or {}).get('registration', {}).get('management_url', '')).hostname or ''
    except ValueError:
        return ''


def field(label: str, widget) -> Vertical:
    """A labelled form field: filled inputs stay recognisable (placeholders vanish once typed into)."""
    return Vertical(Label(label), widget, classes='field')


def parse_parameters(text: str) -> dict:
    """`Key = value` lines → protocol parameters (integers for junk/padding sizes)."""
    result = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            raise ValueError(f'строка {number}: ожидается «Параметр = значение»')
        key, value = (part.strip() for part in line.split('=', 1))
        if key in result:
            raise ValueError(f'параметр {key} указан дважды')
        result[key] = int(value) if key in NUMERIC else value
    return result


def format_parameters(parameters: dict) -> str:
    return '\n'.join(f'{key} = {value}' for key, value in parameters.items())


class ProfileScreen(ProfileEditor):
    """Draft editor. Any edit invalidates validation; Apply needs a fresh Save + Validate."""

    BINDINGS = [Binding('escape', 'dismiss(False)', 'Закрыть')]

    def __init__(self, api: ControllerAPI, nodes: list[dict], squads: list[dict], profile: dict | None,
                 profiles: list[dict] | None = None):
        super().__init__()
        self.api, self.nodes, self.squads, self.initial = api, nodes, squads, profile
        self.profiles = profiles or []
        self.port_touched = profile is not None  # an existing profile keeps its port and endpoint
        self.host_touched = profile is not None
        only = self.nodes[0] if len(self.nodes) == 1 else None
        self.default_node = self.node_by_id((profile.get('node_ids') or [None])[0]) if profile else only
        self.profile_id = (profile or {}).get('profile_id') or str(uuid4())
        self.saved = profile is not None and self.default_node is not None
        self.digest = None

    def compose(self) -> ComposeResult:
        p = self.initial or {}
        net = p.get('network', {})
        proto = p.get('protocol', {'version': '3.1', 'parameters': random_parameters('3.1')})
        version = proto.get('version', '3.1')
        versions = [(f'AmneziaWG {v}', v) for v in reversed(VERSIONS)]
        if version not in VERSIONS:
            versions.append((f'{version} (не поддерживается)', version))
        chosen = set(p.get('access', {}).get('squad_ids', []))
        squads = [(f'{s["name"]}  ·  {s["members"]} польз.', s['uuid'], s['uuid'] in chosen) for s in self.squads]
        with Vertical(classes='dialog'):
            yield Label('AWG-профиль · ' + (p['name'] if p else 'новый'), classes='title', markup=False)
            with VerticalScroll(classes='form'):
                yield field('Название в подписке (видят пользователи)',
                            Input(p.get('name', ''), placeholder='например: Germany · AWG', id='name'))
                yield field('Нода', Select([(n['registration']['name'], n['registration']['node_id']) for n in self.nodes],
                                           prompt='выберите ноду', id='node',
                                           value=self.default_node['registration']['node_id'] if self.default_node else Select.NULL))
                with Horizontal(classes='row endpoint'):
                    yield field('Endpoint — адрес ноды для клиентов (подставлен адрес ноды)',
                                Input(p.get('endpoint', {}).get('host', '') or node_host(self.default_node),
                                      placeholder='de.example.com', id='host'))
                    port = p.get('endpoint', {}).get('port') or suggest_port(self.default_node, self.profiles, self.profile_id)
                    yield field('UDP-порт (открыт на ноде)', Input(str(port), id='port'))
                with Horizontal(classes='row'):
                    yield field('Пул адресов IPv4', Input(net.get('ipv4_pool', '10.8.0.0/24'), id='pool'))
                    yield field('IP сервера в пуле', Input(net.get('server_ipv4', '10.8.0.1'), id='server'))
                    yield field('MTU', Input(str(net.get('mtu', 1380)), id='mtu'))
                with Horizontal(classes='row'):
                    yield field('DNS для клиентов', Input(', '.join(p.get('dns_servers', ['1.1.1.1', '1.0.0.1'])), id='dns'))
                    yield field('AllowedIPs клиентов', Input(', '.join(net.get('client_allowed_ips', ['0.0.0.0/0'])), id='allowed'))
                yield field('Кто получает AWG — Internal Squads Remnawave (пробел — отметить)',
                            SelectionList(*squads, id='squads') if squads else
                            Static('В Remnawave нет Internal Squads — создайте группу в панели.', classes='hint'))
                with Horizontal(classes='version-row'):
                    yield field('Версия протокола', Select(versions, value=version, allow_blank=False, id='version'))
                    yield Button('Сгенерировать параметры', id='generate', disabled=version not in VERSIONS)
                    yield Button('Дополнить', id='complete', disabled=version not in VERSIONS)
                yield field('Параметры протокола (Параметр = значение)',
                            TextArea(format_parameters(proto.get('parameters', {})), id='parameters'))
            yield Static('Сохранение не меняет работающий туннель: Сохранить → Проверить → Применить.', id='status')
            with Horizontal(classes='buttons'):
                yield Button('Закрыть', id='close')
                yield Button('Сохранить', id='save', variant='primary')
                yield Button('Проверить', id='validate', disabled=not self.saved)
                yield Button('Применить', id='apply', variant='success', disabled=True)

    def node_by_id(self, node_id):
        return next((n for n in self.nodes if n['registration']['node_id'] == node_id), None)

    @on(Input.Changed, '#port')
    def port_edited(self, event: Input.Changed):
        if event.input.has_focus:
            self.port_touched = True

    @on(Input.Changed, '#host')
    def host_edited(self, event: Input.Changed):
        if event.input.has_focus:
            self.host_touched = True

    def draft(self) -> dict:
        if not self.squads:
            raise ValueError('создайте Internal Squad в Remnawave и заново откройте профиль')
        value = lambda widget_id: self.query_one(f'#{widget_id}', Input).value.strip()
        split = lambda text: [item.strip() for item in text.replace(';', ',').split(',') if item.strip()]
        node = self.query_one('#node', Select).value
        return {'profile_id': self.profile_id, 'name': value('name'), 'enabled': True,
                'endpoint': {'host': value('host'), 'port': int(value('port'))},
                'network': {'ipv4_pool': value('pool'), 'server_ipv4': value('server'), 'mtu': int(value('mtu')),
                            'client_allowed_ips': split(value('allowed'))},
                'protocol': {'adapter_id': 'amneziawg-go-v3', 'version': self.query_one('#version', Select).value,
                             'parameters': parse_parameters(self.query_one('#parameters', TextArea).text)},
                'dns_servers': split(value('dns')),
                'access': {'squad_ids': list(self.query_one('#squads', SelectionList).selected), 'user_ids': []},
                'node_ids': [] if node is Select.NULL else [node]}

    def status(self, text: str):
        self.query_one('#status', Static).update(text)

    def changed(self):
        self.edit_revision += 1
        self.saved, self.digest = False, None
        self.query_one('#validate', Button).disabled = True
        self.query_one('#apply', Button).disabled = True

    @on(Input.Changed)
    @on(TextArea.Changed)
    @on(SelectionList.SelectedChanged)
    def edited(self, event):
        if self.is_mounted and getattr(event, 'control', None) is not None and event.control.has_focus:
            self.changed()
            self.status('Черновик изменён: сохраните и проверьте заново.')

    @on(Select.Changed, '#version')
    @on(Select.Changed, '#node')
    def select_changed(self, event: Select.Changed):
        if event.select.id == 'version':
            for button in self.query('#generate, #complete'):
                button.disabled = event.value not in VERSIONS
        if event.select.id == 'node' and event.value is not Select.NULL:
            node = self.node_by_id(event.value)
            if not self.port_touched:
                self.query_one('#port', Input).value = str(suggest_port(node, self.profiles, self.profile_id))
            if not self.host_touched and node_host(node):
                self.query_one('#host', Input).value = node_host(node)
        if event.select.has_focus:  # a user choice, not the initial/programmatic value
            self.changed()
            self.status('Черновик изменён: сохраните и проверьте заново.')

    @on(Button.Pressed, '#generate')
    def generate(self):
        version = self.query_one('#version', Select).value
        self.query_one('#parameters', TextArea).text = format_parameters(random_parameters(version))
        self.changed()
        self.status(f'Сгенерированы параметры AmneziaWG {version}.')

    @on(Button.Pressed, '#complete')
    def complete(self):
        # Existing profile: add the missing defaults (I1, 3.1 timings, trailers …), keep keys and headers.
        version = self.query_one('#version', Select).value
        area = self.query_one('#parameters', TextArea)
        try:
            current = parse_parameters(area.text)
        except ValueError as error:
            self.status(f'Ошибка в параметрах: {error}')
            return
        added = {k: v for k, v in random_parameters(version).items() if k not in current}
        if not added:
            self.status('Все параметры уже заданы.')
            return
        area.text = format_parameters(current | added)
        self.changed()
        self.status('Добавлено: ' + ', '.join(added) + '. Клиенты получат их при обновлении подписки.')

    @on(Button.Pressed, '#close')
    def close_screen(self):
        self.dismiss(False)

    async def save(self):
        self.digest = None
        revision = self.edit_revision
        try:
            draft = self.draft()
            if len(draft['node_ids']) != 1:
                raise ValueError('выберите ноду')
            await self.api.save_profile(draft)
        except (ValueError, APIError) as error:
            self.status(f'[red]Не сохранено:[/] {error}')
            return
        if revision != self.edit_revision:
            return
        self.saved = True
        self.status('Черновик сохранён. Работающий туннель не изменён — выполните проверку.')

    async def validate(self):
        self.digest = None
        revision = self.edit_revision
        try:
            result = await self.api.validate_profile(self.profile_id)
        except APIError as error:
            self.status(f'[red]Проверка не выполнена:[/] {error}')
            return
        if revision != self.edit_revision:
            return
        issues = [f'{i["code"]}: {i["message"]}' for r in result.get('results', []) for i in r.get('issues', [])]
        if result.get('valid') and result.get('draft_digest'):
            self.digest = result['draft_digest']
            self.status('[green]Проверка пройдена Agent.[/] Можно применять.')
        else:
            self.status('[red]Проверка не пройдена:[/] ' + ('; '.join(issues) or 'нода недоступна'))

    async def apply(self):
        try:
            await self.api.apply_profile(self.profile_id, self.digest)
        except APIError as error:
            self.status(f'[red]Не применено:[/] {error}')
            return
        self.dismiss(True)


class NodeKeyScreen(ModalScreen[None]):
    """Issue a node certificate and show the one-line installer command for the VPN server."""

    BINDINGS = [Binding('escape', 'dismiss(None)', 'Закрыть')]

    def __init__(self, api: ControllerAPI):
        super().__init__()
        self.api = api
        self.node_id = None

    def compose(self) -> ComposeResult:
        with Vertical(classes='dialog narrow'):
            yield Label('Новая AWG-нода', classes='title')
            with VerticalScroll(classes='form'):
                yield field('Название', Input(placeholder='например: de-1', id='name'))
                with Horizontal(classes='row endpoint'):
                    yield field('Адрес ноды для Controller (домен или IP)', Input(placeholder='de.example.com', id='address'))
                    yield field('Порт управления (TCP)', Input('8443', id='port'))
                yield field('Команда и ключ для VPN-сервера (выделите мышью, чтобы скопировать)',
                            TextArea('Нажмите «Выпустить ключ ноды».', read_only=True, id='command'))
                yield field('ID ноды — заполняется при выпуске ключа; для уже установленной ноды его печатает install-node.sh',
                            Input(placeholder='00000000-0000-0000-0000-000000000000', id='node-id'))
            yield Static('Ключ показывается один раз и нигде не хранится.', id='status')
            with Horizontal(classes='buttons'):
                yield Button('Закрыть', id='close')
                yield Button('Выпустить ключ ноды', id='issue', variant='primary')
                yield Button('Нода установлена — подключить', id='register', variant='success')

    def status(self, text: str):
        self.query_one('#status', Static).update(text)

    @on(Button.Pressed, '#complete')
    def complete(self):
        # Existing profile: add the missing defaults (I1, 3.1 timings, trailers …), keep keys and headers.
        version = self.query_one('#version', Select).value
        area = self.query_one('#parameters', TextArea)
        try:
            current = parse_parameters(area.text)
        except ValueError as error:
            self.status(f'Ошибка в параметрах: {error}')
            return
        added = {k: v for k, v in random_parameters(version).items() if k not in current}
        if not added:
            self.status('Все параметры уже заданы.')
            return
        area.text = format_parameters(current | added)
        self.changed()
        self.status('Добавлено: ' + ', '.join(added) + '. Клиенты получат их при обновлении подписки.')

    @on(Button.Pressed, '#close')
    def close_screen(self):
        self.dismiss(None)

    @on(Button.Pressed, '#issue')
    def issue(self):
        ca_dir = Path(os.environ.get('AWG_PKI_CA_DIR', '/pki-ca'))
        controller_id = os.environ.get('AWG_CONTROLLER_ID', '')
        try:
            self.node_id = uuid4()
            bundle = node_bundle(ca_dir, controller_id, self.node_id,
                                 management_port=int(self.query_one('#port', Input).value.strip() or 8443))
        except (OSError, ValueError) as error:
            self.status(f'[red]Нет доступа к CA расширения:[/] {type(error).__name__}')
            return
        # The key is pasted at the installer prompt, never put on a command line (ps, shell history, sudo logs).
        self.query_one('#command', TextArea).text = (
            '# На VPN-сервере, из каталога проекта, выполните и вставьте ключ, когда установщик спросит\n'
            '# (UDP-порт AmneziaWG выберется случайно; TUI сам подставит его в профиль этой ноды):\n'
            'sudo ./install-node.sh --image-registry ghcr.io/bekosa/rw-amneziawg\n\n# Ключ ноды:\n' + bundle + '\n')
        self.query_one('#node-id', Input).value = str(self.node_id)
        self.status('Скопируйте команду и ключ (выделите мышью). Ключ показывается один раз и нигде не хранится; '
                    'после установки нажмите «Подключить» (окно можно закрыть — ID ноды печатает установщик).')

    @on(Button.Pressed, '#register')
    async def register(self):
        try:
            node_id = str(UUID(self.query_one('#node-id', Input).value.strip()))
        except ValueError:
            self.status('[red]Укажите ID ноды[/] — его выводит install-node.sh («Node … is running»).')
            return
        name = self.query_one('#name', Input).value.strip() or 'awg-node'
        address = self.query_one('#address', Input).value.strip()
        port = self.query_one('#port', Input).value.strip()
        if ':' in address and not address.startswith('['):
            address = f'[{address}]'  # IPv6 literal in a URL
        try:
            await self.api.register_node({'node_id': node_id, 'name': name,
                                          'management_url': f'https://{address}:{int(port)}', 'enabled': True})
        except (ValueError, APIError) as error:
            self.status(f'[red]Нода не подключена:[/] {error}. Проверьте, что Agent запущен и порт доступен.')
            return
        self.dismiss(None)


class AWGApp(App):
    TITLE = 'AmneziaWG · Remnawave extension'
    CSS = """
    ProfileScreen, NodeKeyScreen, TrustTunnelProfileScreen, TrustTunnelExportScreen { align: center middle; background: $background 60%; }
    .dialog { width: 110; max-width: 96%; height: 94%; border: round $accent; background: $panel; }
    .dialog.narrow { width: 96; height: 32; max-height: 96%; }
    .dialog > .title { width: 1fr; padding: 1 2 0 2; text-style: bold; color: $accent; }
    .form { height: 1fr; padding: 1 2 0 2; }
    .field { height: auto; margin-bottom: 1; }
    .field > Label { color: $text-muted; padding-left: 1; }
    .row { height: auto; margin-bottom: 1; }
    .row > .field { width: 1fr; margin: 0 2 0 0; }
    .row > .field:last-of-type { margin-right: 0; }
    .row.endpoint > .field { width: 3fr; }
    .row.endpoint > .field:last-of-type { width: 1fr; }
    .version-row { height: auto; }
    .version-row > .field { width: 1fr; }
    #generate { margin: 1 0 0 2; min-width: 28; }
    #complete { margin: 1 0 0 1; min-width: 14; }
    #squads { height: auto; max-height: 8; }
    #parameters { height: 16; }
    #command { height: 8; }
    #export-content { height: 18; }
    .hint { color: $warning; padding-left: 1; }
    #status { height: auto; min-height: 1; padding: 0 3; color: $text-muted; }
    .buttons { height: auto; align-horizontal: right; padding: 1 2; border-top: solid $primary 30%; }
    .buttons > Button { margin-left: 1; min-width: 14; height: 3; }
    #connection { background: $boost; padding: 0 1; color: $success; }
    #connection.stale { background: $warning 15%; color: $warning; }
    .peer-detail { background: $boost; padding: 0 1; height: auto; max-height: 3; }
    #peer-count, #tt-count { padding: 0 1; color: $text-muted; }
    TabPane > DataTable { height: 1fr; }
    TabPane > DataTable > .datatable--header { background: $primary-darken-2; text-style: bold; }

    .tab-hint { color: $text-muted; padding: 0 1 1 1; }
    """
    BINDINGS = [Binding('r', 'refresh', 'Обновить'), Binding('n', 'new', 'Создать'), Binding('e', 'edit', 'Изменить'),
                Binding('k', 'rotate', 'Сменить ключ'), Binding('s', 'reconcile', 'Синхронизировать'),
                Binding('x', 'export_trusttunnel', 'TT экспорт'),
                Binding('slash', 'search', 'Поиск', key_display='/'),
                Binding('escape', 'leave_search', show=False), Binding('q', 'quit', 'Выход')]

    def __init__(self, api: ControllerAPI, refresh_seconds: float = 15):
        super().__init__()
        self.api, self.refresh_seconds = api, refresh_seconds
        self.data = {'nodes': [], 'profiles': [], 'peers': [], 'errors': []}
        self.loaded = False
        self.last_success = None
        self.trusttunnel_data = {'profiles': [], 'status': [], 'peers': []}

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static('Подключение к Controller…', id='connection', markup=False)
        with TabbedContent(id='tabs'):
            with TabPane('Обзор', id='overview'):
                yield Overview()
            with TabPane('Ноды', id='nodes'):
                yield Static('n — новая нода; e — управление протоколами, портами и состоянием выбранной ноды', classes='tab-hint')
                yield DataTable(id='nodes-table', cursor_type='row')
            with TabPane('Профили', id='profiles'):
                yield Static('n — создать профиль, e — изменить выбранный', classes='tab-hint')
                yield DataTable(id='profiles-table', cursor_type='row')
            with TabPane('Пользователи', id='peers'):
                yield Static('Онлайн ≈ рукопожатие за 180 с · k — сменить ключ · → ещё столбцы',
                             classes='tab-hint')
                yield Input(placeholder='/  Имя, UUID, IP, нода или статус (онлайн, офлайн, нет данных)', id='peer-filter')
                yield Static('', id='peer-count')
                yield DataTable(id='peers-table', cursor_type='row', fixed_columns=1)
                yield Static('', id='peer-detail', classes='peer-detail', markup=False)
            with TabPane('Ошибки', id='errors'):
                yield DataTable(id='errors-table', cursor_type='row')
            with TabPane('TrustTunnel', id='trusttunnel'):
                yield Static('n — создать TT профиль, e — изменить. Ревизии: desired / applied.', classes='tab-hint')
                yield Static('Откройте раздел для загрузки данных Controller.', id='trusttunnel-status', markup=False)
                yield DataTable(id='trusttunnel-table', cursor_type='row')
            with TabPane('TT пользователи', id='trusttunnel-peers'):
                yield Static('Онлайн = открытая сессия · k — сменить ключ · x — экспорт · → ещё столбцы', classes='tab-hint')
                yield Input(placeholder='/  Имя, профиль, нода, UUID или статус (онлайн, офлайн, нет данных)', id='tt-filter')
                yield Static('', id='tt-count')
                yield DataTable(id='trusttunnel-peers-table', cursor_type='row', fixed_columns=1)
                yield Static('', id='tt-detail', classes='peer-detail', markup=False)
        yield Footer()

    def on_mount(self):
        self.query_one('#nodes-table', DataTable).add_columns('Нода', 'Agent', 'Состояние', 'Ревизия', 'Порт', 'Связь', 'Версия Agent / ядро AmneziaWG')
        self.query_one('#profiles-table', DataTable).add_columns('Профиль', 'AWG', 'Endpoint', 'Pool', 'Squads', 'Статус')
        for selector, activity, address in (
            ('#peers-table', 'Рукопожатие', 'IP'),
            ('#trusttunnel-peers-table', 'Активность', 'Профиль'),
        ):
            table = self.query_one(selector, DataTable)
            table.add_column('Пользователь', width=14, key='user')
            table.add_columns('Связь', activity, 'Всего', '↑ Отдано', '↓ Принято', 'Доступ')
            table.add_column(address, key='address')
            table.add_column('Нода', key='node')
            table.add_column('UUID пользователя')
        self.query_one('#errors-table', DataTable).add_columns('Время', 'Код', 'Объект')
        self.query_one('#trusttunnel-table', DataTable).add_columns('Профиль', 'Endpoint', 'Нода / Agent', 'Capabilities',
            'Состояние / health', 'Desired / applied', 'Сертификат', 'Истекает', 'Повтор ACME', 'Ошибка')
        self.query_one('#trusttunnel-peers-table', DataTable).add_column('Версия ключа')
        self.load()
        self.set_interval(self.refresh_seconds, self.poll)

    def poll(self):
        # A slow Controller must get a chance to finish before the next timer tick.
        if not any(w.group in ('dashboard', 'trusttunnel') for w in self.workers):
            self.load()

    async def on_unmount(self):
        await self.api.close()  # same event loop that used the client

    async def snapshot(self, names, prefix=''):
        # Publish one complete set: actions look up IDs from the currently displayed rows.
        results = await asyncio.gather(*(self.api.items(prefix + name) for name in names),
                                       return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
        return dict(zip(names, results, strict=True))

    @work(exclusive=True, group='dashboard')
    async def load(self):
        try:
            data = await self.snapshot(self.data)
        except APIError as error:
            status = self.query_one('#connection', Static)
            status.add_class('stale')
            age = f'Данные на {self.last_success}' if self.last_success else 'Нет данных'
            status.update(f'{age}  ·  {error}  ·  r — повторить')
            if not self.loaded:
                self.query_one('#summary', Static).update('Не удалось загрузить обзор AWG')
            # Keep historical counts and identities, invalidate only live observations.
            for dataset, render in ((self.data, self.render_peers), (self.trusttunnel_data, self.render_tt_peers)):
                if any(p.get('online') is not None for p in dataset['peers']):
                    dataset['peers'] = [dict(p, online=None) for p in dataset['peers']]
                    render()
            if self.loaded:
                self.query_one(Overview).show_snapshot(self.data)
            return
        if not self.is_running:
            return
        previous, self.data = self.data, data
        status = self.query_one('#connection', Static)
        self.last_success = datetime.now().strftime('%d.%m %H:%M:%S')
        status.remove_class('stale')
        status.update(f'AWG  ·  Обновлено {self.last_success}  ·  Интервал {self.refresh_seconds:g} с')
        if data != previous or not self.loaded:
            self.render_all(refresh_peers=not self.loaded or data['peers'] != previous['peers']
                            or node_names(data['nodes']) != node_names(previous['nodes']))
            self.loaded = True
        if self.active_tab() in ('trusttunnel', 'trusttunnel-peers'):
            self.load_trusttunnel()

    @on(TabbedContent.TabActivated, '#tabs')
    def switch_tab(self, event):
        self.refresh_bindings()
        if event.pane.id in ('trusttunnel', 'trusttunnel-peers'):
            self.load_trusttunnel()

    @work(exclusive=True, group='trusttunnel')
    async def load_trusttunnel(self):
        try:
            data = await self.snapshot(self.trusttunnel_data, 'trusttunnel/')
        except APIError as error:
            self.trusttunnel_data = {'profiles': [], 'status': [], 'peers': []}
            self.query_one('#trusttunnel-table', DataTable).clear()
            self.query_one('#trusttunnel-peers-table', DataTable).clear()
            self.query_one('#tt-detail', Static).update('')
            self.query_one('#tt-count', Static).update('TrustTunnel: ' + str(error))
            self.query_one('#trusttunnel-status', Static).update('TrustTunnel: ' + str(error))
            return
        self.trusttunnel_data = data
        self.query_one('#trusttunnel-status', Static).update('Save → Validate → Apply. READY требует healthy runtime и проверенный production сертификат.')
        nodes = {n['registration']['node_id']: n for n in self.data['nodes']}
        table = self.query_one('#trusttunnel-table', DataTable)
        selected = selected_key(table)
        table.clear()
        deployments = {(d['profile_id'], d['node_id']): d for d in data['status']}
        for item in data['profiles']:
            p = item['draft']
            node_id = next(iter(p.get('node_ids', [])), None)
            deployment = deployments.get((item['id'], node_id), {})
            actual = deployment.get('actual') or {}
            node = nodes.get(node_id, {})
            capabilities = (node.get('capabilities') or {}).get('protocols', [])
            capability = next((cap for cap in capabilities if cap['adapter_id'] == 'trusttunnel'), None)
            features = ('trusttunnel ' + ', '.join(capability.get('versions', [])) + ' · ' +
                        ', '.join(capability.get('features', []))) if capability else 'TT не заявлен'
            error = actual.get('certificate_error_code') or (actual.get('error') or {}).get('code') or '—'
            table.add_row(Text(p['name']), f'{p["endpoint"]["host"]}:{p["endpoint"]["port"]}',
                Text((node.get('registration') or {}).get('name', str(node_id or '—')) + (' / online' if node.get('online') else ' / offline')),
                features,
                actual.get('state', 'DRAFT') + (' / healthy' if actual.get('healthy') else ' / unhealthy'),
                f'{actual.get("desired_revision") or "—"} / {actual.get("applied_revision") or "—"}',
                actual.get('certificate_state', 'ABSENT'), when(actual.get('not_after')), when(actual.get('next_attempt_at')),
                error, key=item['id'])
        restore_selection(table, selected)
        self.render_tt_peers()

    @on(Input.Changed, '#tt-filter')
    def render_tt_peers(self):
        data = self.trusttunnel_data
        profiles = {item['id']: item['draft']['name'] for item in data['profiles']}
        nodes = node_names(self.data['nodes'])
        needle = self.query_one('#tt-filter', Input).value.strip().casefold()
        table = self.query_one('#trusttunnel-peers-table', DataTable)
        selected = selected_key(table)
        table.clear()
        for peer in data['peers']:
            user = peer.get('username') or peer['user_id']
            profile = profiles.get(peer['profile_id'], peer['profile_id'])
            node = nodes.get(peer['node_id'], peer['node_id'])
            self.add_peer(table, needle, peer, user, profile, node, tt=True)
        restore_selection(table, selected)
        self.show_peer_detail(table)
        self.show_count('#tt-count', table.row_count, len(data['peers']), needle)

    def render_all(self, *, refresh_peers=True):
        nodes, profiles = self.data['nodes'], self.data['profiles']
        self.query_one(Overview).show_snapshot(self.data)
        table = self.query_one('#nodes-table', DataTable)
        selected = selected_key(table)
        table.clear()
        for node in nodes:
            deployments = node['deployments'] or [{}]
            for d in deployments:
                table.add_row(Text(node['registration']['name']), 'online' if node['online'] else 'offline', d.get('state', '—'),
                              f'{d.get("applied_revision") or "—"} / {d.get("desired_revision") or "—"}',
                              str(d.get('listen_port') or '—'), when(node.get('last_seen_at')),
                              (node.get('capabilities') or {}).get('agent_version', '—'),
                              key=f'{node["registration"]["node_id"]}:{d.get("deployment_id", "")}')
        restore_selection(table, selected)
        table = self.query_one('#profiles-table', DataTable)
        selected = selected_key(table)
        table.clear()
        for item in profiles:
            p = item['draft']
            status = 'применён' if item.get('active') == item['draft'] else ('проверен' if item.get('validated_digest') else 'черновик')
            table.add_row(Text(p['name']), p['protocol']['version'], f'{p["endpoint"]["host"]}:{p["endpoint"]["port"]}',
                          p['network']['ipv4_pool'], str(len(p['access']['squad_ids'])), status, key=item['id'])
        restore_selection(table, selected)
        if refresh_peers:
            self.render_peers()
        table = self.query_one('#errors-table', DataTable)
        table.clear()
        for error in self.data['errors']:
            table.add_row(when(error['created_at']), error['code'], str(error.get('entity_id') or '—'))

    @on(Input.Changed, '#peer-filter')
    def render_peers(self, _event=None):
        needle = self.query_one('#peer-filter', Input).value.strip().casefold()
        table = self.query_one('#peers-table', DataTable)
        selected = selected_key(table)
        table.clear()
        nodes = node_names(self.data['nodes'])
        for peer in self.data['peers']:
            node = nodes.get(peer.get('node_id'), peer.get('node_id') or '—')
            self.add_peer(table, needle, peer, peer.get('username') or peer['user_id'], peer['ipv4'], node)
        restore_selection(table, selected)
        self.show_peer_detail(table)
        self.show_count('#peer-count', table.row_count, len(self.data['peers']), needle)

    @staticmethod
    def add_peer(table, needle, peer, user, address, node, *, tt=False):
        status = online_state(peer)
        activity = when(peer.get('last_activity_at', peer.get('latest_handshake')))
        metrics = (status, activity, *peer_traffic(peer), peer_state(peer))
        # Search only display fields and stable IDs, never protocol credentials.
        fields = (user, *metrics, address, node, peer['user_id'], peer.get('node_id') or '', peer.get('profile_id') or '')
        if needle in ('онлайн', 'офлайн', 'нет данных'):
            if needle != status:
                return
        elif needle not in ' '.join(fields).casefold():
            return
        extra = (str(peer['credential_generation']),) if tt else ()
        table.add_row(Text(user), *metrics, Text(address), Text(node), peer['user_id'], *extra, key=peer['id'])

    @on(DataTable.RowHighlighted, '#peers-table')
    @on(DataTable.RowHighlighted, '#trusttunnel-peers-table')
    def highlight_peer(self, event):
        self.show_peer_detail(event.data_table)

    def show_peer_detail(self, table):
        target = '#tt-detail' if table.id == 'trusttunnel-peers-table' else '#peer-detail'
        key = selected_key(table)
        label = ' · '.join(str(table.get_cell(key, column)) for column in ('user', 'address', 'node')) if key else ''
        self.query_one(target, Static).update(label)

    def show_count(self, target, visible, total, needle):
        count = f'Показано {visible} из {total}' if visible else (
            'Нет совпадений' if needle else 'Подключений пока нет')
        self.query_one(target, Static).update(count + ('  ·  Esc — сбросить' if needle else ''))

    def check_action(self, action, parameters):
        tabs = {
            'rotate': ('peers', 'trusttunnel-peers'), 'export_trusttunnel': ('trusttunnel-peers',),
            'edit': ('nodes', 'profiles', 'trusttunnel'), 'search': ('peers', 'trusttunnel-peers'),
            'leave_search': ('peers', 'trusttunnel-peers'), 'new': ('overview', 'nodes', 'profiles', 'trusttunnel', 'trusttunnel-peers'),
        }
        if action in tabs:
            return self.is_mounted and self.active_tab() in tabs[action]
        return super().check_action(action, parameters)

    def active_filter(self):
        return self.query_one('#tt-filter' if self.active_tab() == 'trusttunnel-peers' else '#peer-filter', Input)

    def action_search(self):
        self.active_filter().focus()

    def action_leave_search(self):
        self.active_filter().value = ''
        self.focus_results()

    @on(Input.Submitted, '#peer-filter')
    @on(Input.Submitted, '#tt-filter')
    def focus_results(self):
        self.query_one(f'#{self.active_tab()}-table', DataTable).focus()

    def active_tab(self) -> str:
        return self.query_one('#tabs', TabbedContent).active

    @work(exclusive=True, group='editor')
    async def open_profile(self, profile: dict | None, tab: str):
        try:
            squads = await self.api.squads()
        except APIError as error:
            self.notify(f'Squads Remnawave недоступны: {error}', severity='error')
            return
        if self.screen is not self.default_screen or self.active_tab() != tab:
            return
        if tab == 'trusttunnel':
            await self.open_trusttunnel_profile(profile, squads)
            return
        def done(applied):
            if applied:
                self.notify('Apply принят. Нода получит ревизию; READY появится на вкладке «Ноды».', title='Профиль')
            self.load()
        await self.push_screen(ProfileScreen(self.api, self.data['nodes'], squads, profile, self.data['profiles']), done)

    async def action_new(self):
        if self.active_tab() == 'nodes':
            await self.push_screen(NodeKeyScreen(self.api), lambda _: self.load())
        elif self.active_tab() in ('trusttunnel', 'trusttunnel-peers'):
            self.query_one('#tabs', TabbedContent).active = 'trusttunnel'
            self.open_profile(None, 'trusttunnel')
        else:
            self.query_one('#tabs', TabbedContent).active = 'profiles'
            self.open_profile(None, 'profiles')

    async def action_edit(self):
        if self.active_tab() == 'nodes':
            table = self.query_one('#nodes-table', DataTable)
            if table.row_count:
                key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
                node_id = key.split(':', 1)[0]
                node = next(n for n in self.data['nodes'] if n['registration']['node_id'] == node_id)
                await self.push_screen(NodeResourcesScreen(self.api, node_id, node['registration']['name']),
                                       lambda _: self.load())
            return
        if self.active_tab() == 'trusttunnel':
            table = self.query_one('#trusttunnel-table', DataTable)
            if table.row_count:
                key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
                item = next(i for i in self.trusttunnel_data['profiles'] if i['id'] == key)
                self.open_profile(item['draft'], 'trusttunnel')
            return
        table = self.query_one('#profiles-table', DataTable)
        if self.active_tab() != 'profiles' or not table.row_count:
            return
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        item = next(i for i in self.data['profiles'] if i['id'] == key)
        self.open_profile(item['draft'], 'profiles')

    async def action_rotate(self):
        tab = self.active_tab()
        if tab not in ('peers', 'trusttunnel-peers'):
            return
        tt = tab == 'trusttunnel-peers'
        key = selected_key(self.query_one(f'#{tab}-table', DataTable))
        if key is None:
            return
        data = self.trusttunnel_data if tt else self.data
        peer = next(p for p in data['peers'] if p['id'] == key.value)

        def done(changed):
            if changed:
                self.notify('Данные доступа изменены. Пользователю нужно обновить подписку.')
                if tt:
                    self.load_trusttunnel()
                else:
                    self.load()

        await self.push_screen(RotationScreen(self.api, peer, tt), done)

    async def action_reconcile(self):
        try:
            await self.api.reconcile()
        except APIError as error:
            self.notify(str(error), severity='error')
            return
        self.notify('Синхронизация с Remnawave запущена.')

    def action_refresh(self):
        self.load()

    async def open_trusttunnel_profile(self, profile, squads):
        def done(applied):
            if applied:
                self.notify('Apply принят. Выдача сертификата может продолжаться; проверьте состояние TrustTunnel.')
            self.load_trusttunnel()
        await self.push_screen(TrustTunnelProfileScreen(self.api, self.data['nodes'], squads, profile), done)

    async def action_export_trusttunnel(self):
        if self.active_tab() != 'trusttunnel-peers':
            return
        table = self.query_one('#trusttunnel-peers-table', DataTable)
        if not table.row_count:
            return
        peer_id = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        peer = next(p for p in self.trusttunnel_data['peers'] if p['id'] == peer_id)
        label = ' · '.join(str(table.get_cell(peer_id, key)) for key in ('user', 'address', 'node'))
        if peer.get('username'):
            label += f"\n{peer['user_id']}"
        await self.push_screen(TrustTunnelExportScreen(self.api, peer_id, label))
