"""`python -m awg_tui` — terminal UI; `status`, `peers`, `tt-peers`, `reconcile` — one-shot commands for scripts."""
import asyncio
import os
import sys

from .api import APIError, ControllerAPI
from .app import AWGApp, peer_state, when
from .overview import online_state, peer_traffic


def client() -> ControllerAPI:
    token = os.environ.get('AWG_ADMIN_TOKEN', '')
    if not token:
        raise SystemExit('AWG_ADMIN_TOKEN is not set')
    return ControllerAPI(os.environ.get('AWG_CONTROLLER_URL', 'http://controller:8080'), token)


async def one_shot(command: str) -> int:
    api = client()
    try:
        if command == 'status':
            for node in await api.items('nodes'):
                states = ', '.join(f'{d["state"]} rev {d.get("applied_revision")}/{d.get("desired_revision")}'
                                   for d in node['deployments']) or 'нет профиля'
                version = (node.get('capabilities') or {}).get('agent_version', 'unknown')
                print(f'{node["registration"]["name"]}: {"online" if node["online"] else "offline"} · {states} · {version}')
        elif command in ('peers', 'tt-peers'):
            tt = command == 'tt-peers'
            if tt:
                profiles = {p['id']: p['draft']['name'] for p in await api.items('trusttunnel/profiles')}
                nodes = {n['registration']['node_id']: n['registration']['name'] for n in await api.items('nodes')}
            for peer in await api.items('trusttunnel/peers' if tt else 'peers'):
                target = (f"{profiles.get(peer['profile_id'], peer['profile_id'])} / "
                          f"{nodes.get(peer['node_id'], peer['node_id'])}" if tt else peer['ipv4'])
                total, upload, download = peer_traffic(peer)
                activity = when(peer.get('last_activity_at') or peer.get('latest_handshake'))
                label = 'активность' if tt else 'handshake'
                print(f'{peer.get("username") or peer["user_id"]:24} {online_state(peer):10} '
                      f'{label} {activity} · всего {total} ↑{upload} ↓{download} · {target} · {peer_state(peer)}')
        elif command == 'reconcile':
            await api.reconcile()
            print('reconcile requested')
        else:
            print(__doc__)
            return 2
        return 0
    except APIError as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    finally:
        await api.close()


def main():
    if len(sys.argv) > 1:
        raise SystemExit(asyncio.run(one_shot(sys.argv[1])))
    # The HTTP client lives on Textual's event loop and is closed there (AWGApp.on_unmount).
    AWGApp(client()).run()


if __name__ == '__main__':
    main()
