"""Shared request lifecycle for AWG and TrustTunnel profile editors."""
from textual import on, work
from textual.screen import ModalScreen
from textual.widgets import Button


class ProfileEditor(ModalScreen[bool]):
    busy = False
    edit_revision = 0

    @on(Button.Pressed, '#save, #validate, #apply')
    def submit(self, event: Button.Pressed):
        if self.busy or event.button.disabled:
            return
        self.busy = True
        # A successful apply dismisses the editor; do not silently discard newer edits.
        if event.button.id == 'apply':
            self.query_one('.form').disabled = True
        for button in self.query('#save, #validate, #apply'):
            button.disabled = True
        self.status('Ожидание ответа Controller…')
        self.run_operation(event.button.id)

    @work
    async def run_operation(self, operation: str):
        try:
            if operation == 'save':
                await self.save()
            elif operation == 'validate':
                await self.validate()
            else:
                await self.apply()
        finally:
            self.busy = False
            if self.is_current:
                self.query_one('.form').disabled = False
                self.query_one('#save', Button).disabled = False
                self.query_one('#validate', Button).disabled = not self.saved
                self.query_one('#apply', Button).disabled = not self.saved or self.digest is None
