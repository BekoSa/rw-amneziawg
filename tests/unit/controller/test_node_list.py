"""The TUI node list must read all deployments in a single database snapshot."""
import os
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from awg_controller.app import create_app
from awg_controller.db import Database


@pytest.mark.asyncio
async def test_node_list_single_query_includes_empty_nodes_and_excludes_missing_actual():
    url = os.environ.get('TEST_DATABASE_URL')
    if not url:
        pytest.skip('requires isolated PostgreSQL')
    db = Database(url)
    await db.migrate()
    async with db.connect() as conn:
        await conn.execute("""
            CREATE TEMP TABLE awg_nodes (LIKE public.awg_nodes INCLUDING ALL);
            CREATE TEMP TABLE awg_deployments (LIKE public.awg_deployments INCLUDING ALL);
            INSERT INTO awg_nodes (id,registration,capabilities,online,last_seen_at) VALUES
              ('00000000-0000-0000-0000-000000000001','{"name":"a"}','{}',true,now()),
              ('00000000-0000-0000-0000-000000000002','{"name":"b"}','{}',true,now()-interval '1 hour'),
              ('00000000-0000-0000-0000-000000000003','{"name":"c"}','{}',true,NULL);
            INSERT INTO awg_deployments (id,node_id,profile_id,actual)
            SELECT gen_random_uuid(),id,gen_random_uuid(),'{"state":"READY"}'
            FROM awg_nodes CROSS JOIN generate_series(1,2) WHERE registration->>'name'='a';
            INSERT INTO awg_deployments (id,node_id,profile_id)
            SELECT gen_random_uuid(),id,gen_random_uuid() FROM awg_nodes WHERE registration->>'name'='b';
        """)
        counted = SimpleNamespace(execute=AsyncMock(wraps=conn.execute))
        app = create_app(SimpleNamespace(
            db=SimpleNamespace(connect=lambda: nullcontext(counted)),
            settings=SimpleNamespace(admin_token='admin-test', ready_max_age=60),
        ))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            response = await client.get('/api/v1/nodes', headers={'Authorization': 'Bearer admin-test'})
        counted.execute.assert_awaited_once()
        items = response.raise_for_status().json()['items']
        assert [node['registration']['name'] for node in items] == ['a', 'b', 'c']
        assert [node['online'] for node in items] == [True, False, False]
        assert [node['deployments'] for node in items] == [[{'state': 'READY'}] * 2, [], []]
        assert set(items[0]) == {'registration', 'capabilities', 'online', 'last_seen_at', 'deployments'}
