"""Node resource controls; profile endpoints remain the source of listener allocations."""
import asyncio
from copy import deepcopy

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, SelectionList, Static

from .api import APIError, ControllerAPI

MIGRATION = ('Требуется одноразовая миграция ноды обновлённым install-node.sh --managed. '
             'Обычный pull образа не добавляет ingress. Существующие AWG/TT профили сохраняются.')
READ_TIMEOUT_SECONDS = 8
NAMES = {'amneziawg': 'AmneziaWG', 'trusttunnel': 'TrustTunnel'}


class NodeResourcesScreen(ModalScreen[bool]):
    BINDINGS = [Binding('escape', 'dismiss(False)', 'Закрыть', priority=True)]

    def __init__(self, api: ControllerAPI, node_id: str, name: str):
        super().__init__()
        self.api, self.node_id, self.node_name = api, node_id, name
        self.resources = {}
        self.validated_plan = None
        self.edit_revision = 0
        # Screen.loading installs a full-screen overlay that intercepts mouse input.
        self.fetching = True
        self.busy = False

    def compose(self) -> ComposeResult:
        with Vertical(classes='dialog'):
            yield Label('Управление нодой · ' + self.node_name, classes='title', markup=False)
            with VerticalScroll(classes='form'):
                yield Static('Загрузка…', id='resource-summary', markup=False)
                yield Label('Установленные протоколы · выберите включённые')
                yield SelectionList(id='resource-protocols')
                yield Static('Порты редактируются в AWG/TT профилях. Выключение протокола снимает его слушатели '
                             'и прерывает подключения. Внешний firewall и DNS настраиваются отдельно.', classes='hint')
                yield Static('', id='resource-bindings', markup=False)
            yield Static('Проверить → Применить', id='resource-status', markup=False)
            with Horizontal(classes='buttons'):
                yield Button('Закрыть', id='resource-close')
                yield Button('Обновить', id='resource-refresh')
                yield Button('Проверить', id='resource-validate', disabled=True)
                yield Button('Применить', id='resource-apply', disabled=True, variant='success')

    def on_mount(self):
        self.start_refresh()

    def start_refresh(self):
        self.fetching = True
        self.query_one('#resource-refresh', Button).disabled = True
        self.run_worker(self.refresh_resources(), group='resources', exclusive=True)

    async def read_resources(self, protocols=None):
        try:
            async with asyncio.timeout(READ_TIMEOUT_SECONDS):
                return await self.api.node_resources(self.node_id, protocols)
        except TimeoutError:
            raise APIError('Истекло время ожидания ответа Controller.') from None

    async def refresh_resources(self):
        self.edit_revision += 1
        self.resources = {}
        self.query_one('#resource-summary', Static).update('Запрашиваю состояние ноды…  Esc — закрыть')
        self.query_one('#resource-bindings', Static).update('')
        self.query_one('#resource-status', Static).update('')
        self.validated_plan = None
        self.query_one('#resource-apply', Button).disabled = True
        self.query_one('#resource-validate', Button).disabled = True
        controls = self.query_one('#resource-protocols', SelectionList)
        controls.disabled = True
        with controls.prevent(SelectionList.SelectedChanged):
            controls.clear_options()
        try:
            resources = await self.read_resources()
        except APIError as error:
            if not self.is_current:
                return
            self.query_one('#resource-summary', Static).update(
                MIGRATION if error.status_code == 404 else str(error))
            self.query_one('#resource-status', Static).update('Обновить — повторить запрос · Esc — закрыть')
            return
        finally:
            self.fetching = False
            if self.is_current:
                self.query_one('#resource-refresh', Button).disabled = False
        if not self.is_current:
            return
        self.resources = resources
        if not resources.get('managed'):
            self.query_one('#resource-summary', Static).update(MIGRATION)
            return
        caps = resources.get('capabilities') or {}
        desired, actual = resources.get('desired') or {}, resources.get('actual') or {}
        enabled = desired.get('enabled_protocols', [])
        installed = caps.get('installed_protocols') or []
        with controls.prevent(SelectionList.SelectedChanged):
            for adapter in installed:
                protocol = adapter['adapter_id']
                if protocol in NAMES:
                    controls.add_option((NAMES[protocol] + ' · ' + ', '.join(adapter.get('versions', [])),
                                         protocol, protocol in enabled))
        controls.disabled = not controls.option_count
        issue = (actual.get('error') or {}).get('code') or resources.get('last_error_code') or '—'
        self.query_one('#resource-summary', Static).update(
            f'Состояние: {actual.get("state", "UNKNOWN")} · backend health: '
            f'{"healthy" if actual.get("healthy") else "не подтверждён"}\n'
            f'Ревизии desired / accepted / applied / LKG: {desired.get("revision", "—")} / '
            f'{actual.get("accepted_revision") or "—"} / {actual.get("applied_revision") or "—"} / '
            f'{actual.get("last_known_good_revision") or "—"}\n'
            f'Dynamic ingress: {"да" if caps.get("supports_dynamic_ingress") else "не подтверждён"} · ошибка: {issue}\n'
            'Внешняя connectivity: UNKNOWN, если не подтверждена отдельной проверкой.')
        observed = actual.get('bindings') or []
        rows = ['Фактические слушатели:']
        for item in observed:
            binding = item.get('binding') or {}
            rows.append(f'{binding.get("transport", "?").upper()} {binding.get("public_address", "*")}:'
                        f'{binding.get("public_port", "?")} · {binding.get("backend_role", "?")} · '
                        f'{item.get("state", "UNKNOWN")} · backend '
                        f'{"ready" if item.get("backend_ready") else "не готов"}'
                        + (' · ' + item['error']['code'] if item.get('error') else ''))
        self.query_one('#resource-bindings', Static).update('\n'.join(rows))
        self.query_one('#resource-validate', Button).disabled = not desired or controls.disabled
        self.render_plan()

    def plan(self):
        desired = deepcopy(self.resources.get('desired') or {})
        desired['enabled_protocols'] = list(self.query_one('#resource-protocols', SelectionList).selected)
        enabled = set(desired['enabled_protocols'])
        desired['bindings'] = [binding for binding in desired.get('bindings', [])
            if ('amneziawg' if binding['backend_role'] == 'awg' else 'trusttunnel') in enabled]
        return desired

    def render_plan(self):
        if not self.resources.get('managed'):
            return
        bindings = self.plan().get('bindings', [])
        text = '\n'.join(f'{b["transport"].upper()} {b.get("public_address", "*")}:{b["public_port"]} · '
                         f'{b["backend_role"]}' for b in bindings) or 'нет слушателей'
        self.query_one('#resource-status', Static).update('План после применения (из профилей):\n' + text)

    @on(SelectionList.SelectedChanged, '#resource-protocols')
    def edited(self):
        if not self.fetching and self.resources.get('managed'):
            self.edit_revision += 1
            self.validated_plan = None
            self.query_one('#resource-apply', Button).disabled = True
            self.query_one('#resource-validate', Button).disabled = True
            self.render_plan()
            self.preview(self.edit_revision, list(self.query_one('#resource-protocols', SelectionList).selected))

    @work(group='resources', exclusive=True)
    async def preview(self, edit_revision, protocols):
        try:
            preview = await self.read_resources(protocols)
        except APIError as error:
            if self.is_current and edit_revision == self.edit_revision:
                self.query_one('#resource-status', Static).update(str(error))
            return
        if self.is_current and edit_revision == self.edit_revision:
            self.resources['desired'] = preview.get('desired')
            self.query_one('#resource-validate', Button).disabled = not bool(preview.get('desired'))
            self.render_plan()

    @on(Button.Pressed, '#resource-close')
    def close_screen(self):
        self.dismiss(False)

    @on(Button.Pressed, '#resource-refresh')
    def reload(self):
        if not self.busy and not self.fetching:
            self.start_refresh()

    @on(Button.Pressed, '#resource-validate')
    def validate(self):
        if self.busy or self.fetching or self.query_one('#resource-validate', Button).disabled:
            return
        self.busy = True
        self.validated_plan = None
        self.query_one('#resource-validate', Button).disabled = True
        self.query_one('#resource-apply', Button).disabled = True
        self.query_one('#resource-status', Static).update('Проверка…')
        self.check_plan(self.plan(), self.edit_revision)

    @work(group='validation')
    async def check_plan(self, plan, edit_revision):
        try:
            result = await self.api.validate_node_resources(self.node_id, plan)
            if not self.is_current or edit_revision != self.edit_revision:
                return
            if result.get('valid'):
                self.validated_plan = plan
                self.query_one('#resource-apply', Button).disabled = False
                text = 'Проверка пройдена. Apply повторно проверит занятость портов.'
            else:
                text = 'Проверка не пройдена: ' + ', '.join(issue['code'] for issue in result.get('issues', []))
            self.query_one('#resource-status', Static).update(text)
        except APIError as error:
            if self.is_current and edit_revision == self.edit_revision:
                self.query_one('#resource-status', Static).update(str(error))
        finally:
            self.busy = False
            if self.is_current and edit_revision == self.edit_revision:
                self.query_one('#resource-validate', Button).disabled = False

    @on(Button.Pressed, '#resource-apply')
    async def apply(self):
        if self.busy or self.fetching or self.validated_plan is None or self.validated_plan != self.plan():
            return
        self.busy = True
        self.query_one('#resource-apply', Button).disabled = True
        try:
            await self.api.apply_node_resources(self.node_id, self.validated_plan,
                (self.resources.get('actual') or {}).get('applied_revision'))
            self.start_refresh()
        except APIError as error:
            self.query_one('#resource-status', Static).update(str(error))
        finally:
            self.validated_plan = None
            self.busy = False
