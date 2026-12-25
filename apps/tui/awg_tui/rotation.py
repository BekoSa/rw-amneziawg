"""Confirm a user-wide change against the identity displayed in the dialog."""
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from .api import APIError, ControllerAPI


class RotationScreen(ModalScreen[bool]):
    BINDINGS = [('escape', 'cancel', 'Отмена')]
    DEFAULT_CSS = """
    RotationScreen { align: center middle; background: $background 70%; }
    RotationScreen > Vertical {
        width: 66; max-width: 98%; height: auto; padding: 1 2;
        border: round $warning; background: $panel;
    }
    RotationScreen #identity { text-style: bold; color: $accent; margin-bottom: 1; }
    RotationScreen #rotation-error { color: $error; }
    RotationScreen Horizontal { height: 3; align-horizontal: right; margin-top: 1; }
    RotationScreen Button { margin-left: 1; }
    """

    def __init__(self, api: ControllerAPI, peer: dict, trusttunnel: bool):
        super().__init__()
        self.api = api
        self.user_id = peer['user_id']
        self.username = peer.get('username')
        self.trusttunnel = trusttunnel
        self.pending = False

    def compose(self) -> ComposeResult:
        with Vertical():
            title = 'Сменить данные доступа TrustTunnel?' if self.trusttunnel else 'Сменить ключ AmneziaWG?'
            yield Static(title)
            identity = f'{self.username}\n{self.user_id}' if self.username else self.user_id
            yield Static(identity, id='identity', markup=False)
            yield Static('Прежние данные перестанут работать. Пользователю потребуется обновить подписку.')
            yield Static('', id='rotation-error', markup=False)
            with Horizontal():
                yield Button('Отмена', id='cancel')
                yield Button('Сменить', id='confirm', variant='error')

    @on(Button.Pressed, '#cancel')
    def action_cancel(self):
        if not self.pending:
            self.dismiss(False)

    @on(Button.Pressed, '#confirm')
    async def confirm(self):
        if self.pending:
            return
        self.pending = True
        buttons = self.query_one(Horizontal)
        buttons.disabled = True
        try:
            if self.trusttunnel:
                await self.api.rotate_trusttunnel_credentials(self.user_id)
            else:
                await self.api.rotate_key(self.user_id)
        except APIError as error:
            self.query_one('#rotation-error', Static).update(str(error))
            buttons.disabled = False
            self.pending = False
            self.query_one('#cancel').focus()
            return
        self.dismiss(True)
