"""Last contact survives peer recreation. Online requires a current observation."""
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from awg_contracts import PeerTraffic, TrafficSnapshot
from awg_controller.app import create_app
from awg_controller.db import Database
from awg_controller.service import Controller


@pytest.mark.asyncio
async def test_awg_activity_and_usage_across_restarts_and_stale_samples():
    if not os.environ.get('TEST_DATABASE_URL'):
        pytest.skip('Docker PostgreSQL required')
    db = Database(os.environ['TEST_DATABASE_URL'])
    await db.migrate()
    settings = SimpleNamespace(admin_token='test', ready_max_age=90, encryption_key=b'k' * 32)
    controller = Controller(db, None, None, settings)
    node, profile, deployment, user, peer, epoch = [uuid4() for _ in range(6)]
    now = datetime.now(UTC)
    async with db.connect() as conn:
        async with conn.transaction(force_rollback=True):
            await conn.execute("INSERT INTO awg_nodes(id,registration,capabilities,online) VALUES(%s,'{}','{}',true)", (node,))
            await conn.execute("INSERT INTO awg_profiles(id,draft) VALUES(%s,'{}')", (profile,))
            await conn.execute("INSERT INTO awg_deployments(id,profile_id,node_id) VALUES(%s,%s,%s)", (deployment,profile,node))
            await conn.execute("INSERT INTO awg_users(id,upstream,encrypted_key,public_key) VALUES(%s,'{}','test','pub')", (user,))
            await conn.execute("INSERT INTO awg_peers(id,user_id,deployment_id,ipv4) VALUES(%s,%s,%s,'10.0.0.2')", (peer,user,deployment))
            from contextlib import nullcontext
            controller.db = SimpleNamespace(connect=lambda: nullcontext(conn))

            async def sample(seq, handshake, rx, *, runtime=epoch, empty=False):
                counter = PeerTraffic(peer_id=peer, public_key='pub', key_generation=1, rx_bytes=str(rx),
                                      tx_bytes='0', latest_handshake=handshake)
                snapshot = TrafficSnapshot(node_id=node, deployment_id=deployment, runtime_epoch=runtime,
                                           sequence=seq, peers=[] if empty else [counter])
                await controller._collect(conn, snapshot)

            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(controller)),
                                         base_url='http://test', headers={'Authorization': 'Bearer test'}) as client:
                async def read():
                    response = (await client.get('/api/v1/peers')).raise_for_status()
                    return next(p for p in response.json()['items'] if p['id'] == str(peer))

                assert (await read())['online'] is None
                await sample(1, now - timedelta(minutes=5), 10)
                assert (await read())['online'] is False
                await sample(2, now, 12)
                assert (await read())['online'] is True
                await sample(3, None, 0, empty=True)
                assert (await read())['online'] is None
                await sample(1, None, 5, runtime=uuid4())
                item = await read()
                assert item['online'] is False and item['rx_total'] == 17
                assert datetime.fromisoformat(item['last_activity_at']) == now
                await conn.execute("UPDATE awg_counter_epochs SET observed_at=now()-interval '2 minutes' WHERE deployment_id=%s", (deployment,))
                assert (await read())['online'] is None
