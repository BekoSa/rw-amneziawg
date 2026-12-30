"""Extension-owned TrustTunnel intent, encrypted credentials and publication gate.

Identity comes from the existing authoritative Remnawave cache. This service
never fetches a second users snapshot or connects to a stock database.
"""
import asyncio
import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from psycopg.types.json import Jsonb
from awg_contracts import (NodeRegistration, TrustTunnelProfile, TrustTunnelCredential,
    TrustTunnelDesired, TrustTunnelActual, TrustTunnelMaterial, TrustTunnelSubscriptionEntry,
    TrustTunnelExportResponse, trusttunnel_digest, wire_payload, content_digest)
from remnawave_client import User
from .agent_client import AgentError
from .domain import KeyVault, eligible
from .db import LOCK_ID
from .managed_node import NODE_LOCK_ID

TT_LOCK_ID = 472319814
TT_RECONCILE_LOCK_ID = 472319816
log = logging.getLogger(__name__)


async def one(conn, query, params=()):
    return await (await conn.execute(query, params)).fetchone()


async def rows(conn, query, params=()):
    return await (await conn.execute(query, params)).fetchall()


class TrustTunnelController:
    def __init__(self, db, upstream, agents, settings):
        self.db, self.upstream, self.agents, self.settings = db, upstream, agents, settings
        self.vault = KeyVault(settings.encryption_key, getattr(settings, 'encryption_key_id', 'default'),
                             getattr(settings, 'previous_encryption_keys', None))
        self.wakeup = None
        self.resources = None
        self._probe_offset = 0

    def _wake(self):
        if self.wakeup is not None:
            self.wakeup.set()

    @staticmethod
    def _credential_context(user_id, generation):
        return f'trusttunnel:{user_id}:{generation}'

    @staticmethod
    def _desired_context(deployment_id, revision):
        return f'trusttunnel:desired:{deployment_id}:{revision}'

    def _decrypt_desired(self, row):
        return TrustTunnelDesired.model_validate_json(self.vault.decrypt(
            self._desired_context(row['id'], row['next_revision']-1), row['encrypted_desired']))

    async def _capabilities(self, registration):
        capabilities = await self.agents.capabilities(registration)
        if capabilities.node_id != registration.node_id or capabilities.runtime == 'mock':
            raise AgentError('Unsupported TrustTunnel agent', 'TRUSTTUNNEL_UNSUPPORTED')
        if not any(p.adapter_id == 'trusttunnel' and '1.0' in p.versions for p in capabilities.protocols):
            raise AgentError('Unsupported TrustTunnel agent', 'TRUSTTUNNEL_UNSUPPORTED')
        return capabilities

    async def save_profile(self, profile):
        async with self.db.connect() as conn:
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (TT_LOCK_ID,))
            await conn.execute('''INSERT INTO tt_profiles(id,draft) VALUES(%s,%s)
                ON CONFLICT(id) DO UPDATE SET draft=EXCLUDED.draft,validated_digest=NULL,updated_at=now()''',
                (profile.profile_id, Jsonb(profile.model_dump(mode='json'))))

    async def _deployment(self, conn, profile_id, node_id):
        existing = await one(conn, 'SELECT * FROM tt_deployments WHERE node_id=%s', (node_id,))
        if existing and existing['profile_id'] != profile_id:
            raise ValueError('Only one TrustTunnel deployment per node is supported')
        await conn.execute('''INSERT INTO tt_deployments(id,profile_id,node_id) VALUES(%s,%s,%s)
            ON CONFLICT(profile_id,node_id) DO NOTHING''', (uuid4(), profile_id, node_id))
        return await one(conn, 'SELECT * FROM tt_deployments WHERE profile_id=%s AND node_id=%s', (profile_id, node_id))

    @staticmethod
    def _local_profile(profile, node):
        registration = NodeRegistration.model_validate(node['registration'])
        enabled = profile.enabled and registration.enabled and node['id'] in profile.node_ids
        # Detachment is a target-local disabled snapshot: exact contract node identity,
        # no users/sessions on the former node, while another node receives its own set.
        return profile.model_copy(update={'node_ids':[node['id']], 'enabled':enabled})

    async def validate_profile(self, profile_id):
        async with self.db.connect() as conn:
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (LOCK_ID,))
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (TT_LOCK_ID,))
            record = await one(conn, 'SELECT draft FROM tt_profiles WHERE id=%s', (profile_id,))
            if not record:
                raise ValueError('Unknown profile')
            profile = TrustTunnelProfile.model_validate(record['draft'])
            node_ids = set(profile.node_ids)
            node_ids.update(r['node_id'] for r in await rows(conn,
                'SELECT node_id FROM tt_deployments WHERE profile_id=%s AND encrypted_desired IS NOT NULL', (profile_id,)))
            results = []
            for node_id in sorted(node_ids, key=str):
                node = await one(conn, 'SELECT * FROM awg_nodes WHERE id=%s', (node_id,))
                if not node:
                    raise ValueError('Unknown node')
                registration = NodeRegistration.model_validate(node['registration'])
                await self._capabilities(registration)
                deployment = await self._deployment(conn, profile_id, node_id)
                clients = self._decrypt_desired(deployment).clients if deployment['encrypted_desired'] else []
                local = self._local_profile(profile, node)
                desired = TrustTunnelDesired(deployment_id=deployment['id'], node_id=node_id,
                    revision=deployment['next_revision'], profile=local, clients=clients if local.enabled else [])
                if self.resources is not None:
                    resources = await self.resources.validate_profile(conn, registration, desired)
                    if resources is not None and not resources.valid:
                        results.append(resources)
                        continue
                result = await self.agents.trusttunnel_validate(registration, desired)
                if result.digest != trusttunnel_digest(desired) or result.revision != desired.revision:
                    raise AgentError('Validation identity mismatch')
                results.append(result)
            valid = bool(results) and all(r.valid for r in results)
            digest = content_digest(profile)
            await conn.execute('UPDATE tt_profiles SET validated_digest=%s WHERE id=%s',
                (digest if valid else None, profile_id))
            return {'valid':valid, 'draft_digest':digest, 'results':[r.model_dump(mode='json') for r in results]}

    async def apply_profile(self, profile_id, digest):
        async with self.db.connect() as conn:
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (LOCK_ID,))
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (TT_LOCK_ID,))
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (NODE_LOCK_ID,))
            record = await one(conn, 'SELECT * FROM tt_profiles WHERE id=%s', (profile_id,))
            if (not record or not record['validated_digest'] or digest != record['validated_digest'] or
                    digest != content_digest(record['draft'])):
                raise ValueError('Profile must pass validation after the last edit')
            if self.resources is not None:
                profile = TrustTunnelProfile.model_validate(record['draft'])
                for node_id in profile.node_ids:
                    node = await one(conn, 'SELECT * FROM awg_nodes WHERE id=%s', (node_id,))
                    if not node:
                        raise ValueError('Unknown node')
                    deployment = await self._deployment(conn, profile_id, node_id)
                    candidate = TrustTunnelDesired(deployment_id=deployment['id'],node_id=node_id,
                        revision=deployment['next_revision'],profile=self._local_profile(profile,node))
                    result = await self.resources.validate_profile(conn, NodeRegistration.model_validate(node['registration']),candidate)
                    if result is not None and not result.valid:
                        raise AgentError('Resource validation expired', result.issues[0].code if result.issues else 'NODE_VALIDATION_FAILED')
            await conn.execute('UPDATE tt_profiles SET active=draft WHERE id=%s', (profile_id,))
        self._wake()

    async def _credential(self, conn, user_id):
        record = await one(conn, 'SELECT * FROM tt_credentials WHERE user_id=%s', (user_id,))
        if not record:
            username = 'tt_' + secrets.token_hex(16)
            context = self._credential_context(user_id, 1)
            encrypted = self.vault.encrypt(context, secrets.token_urlsafe(32))
            await conn.execute('''INSERT INTO tt_credentials(user_id,username,encrypted_password)
                VALUES(%s,%s,%s)''', (user_id, username, encrypted))
            record = await one(conn, 'SELECT * FROM tt_credentials WHERE user_id=%s', (user_id,))
        if self.vault.needs_rotation(record['encrypted_password']):
            context = self._credential_context(user_id, record['credential_generation'])
            encrypted = self.vault.encrypt(context, self.vault.decrypt(context, record['encrypted_password']))
            await conn.execute('UPDATE tt_credentials SET encrypted_password=%s WHERE user_id=%s', (encrypted, user_id))
            record['encrypted_password'] = encrypted
        return record

    async def rotate_credentials(self, user_uuid):
        async with self.db.connect() as conn:
            await conn.execute('SELECT pg_advisory_xact_lock(%s)', (TT_LOCK_ID,))
            user = await one(conn, 'SELECT id FROM awg_users WHERE id=%s AND NOT deleted', (user_uuid,))
            record = await one(conn, 'SELECT * FROM tt_credentials WHERE user_id=%s', (user_uuid,))
            if not user or not record:
                raise ValueError('Unknown TrustTunnel user')
            generation = record['credential_generation']+1
            encrypted = self.vault.encrypt(self._credential_context(user_uuid, generation), secrets.token_urlsafe(32))
            await conn.execute('''UPDATE tt_credentials SET encrypted_password=%s,credential_generation=%s
                WHERE user_id=%s''', (encrypted, generation, user_uuid))
            # The generation gates this user. Only a successful poll may
            # clear a deployment error shared by all its subscribers.
        self._wake()

    async def _desired(self, conn, profile, node, snapshot):
        deployment = await self._deployment(conn, profile.profile_id, node['id'])
        local = self._local_profile(profile, node)
        if self.resources is not None and not await self.resources.protocol_enabled(conn,node['id'],'trusttunnel'):
            local = local.model_copy(update={'enabled':False})
        accepted = set()
        clients = []
        for user_id, user in sorted(snapshot.items(), key=lambda pair:str(pair[0])):
            stored = await one(conn, 'SELECT upstream,usage,deleted FROM awg_users WHERE id=%s', (user_id,))
            if stored:
                # Current authoritative cache facts dominate any older snapshot
                # captured before a disable, expiry or entitlement change.
                user = User.model_validate(stored['upstream'])
            if (not stored or stored['deleted'] or not local.enabled or
                    not eligible(user, local.access.squad_ids, local.access.user_ids,
                                 int(stored['usage']), self.settings.quota_policy)):
                continue
            credential = await self._credential(conn, user_id)
            peer = await one(conn, 'SELECT * FROM tt_peers WHERE user_id=%s AND deployment_id=%s', (user_id, deployment['id']))
            if not peer:
                peer = {'id':uuid4()}
                await conn.execute('''INSERT INTO tt_peers(id,user_id,deployment_id,credential_generation)
                    VALUES(%s,%s,%s,%s)''', (peer['id'], user_id, deployment['id'], credential['credential_generation']))
            else:
                if not peer['present']:
                    # The former session predates this grant, even when the key is unchanged.
                    await conn.execute('UPDATE tt_peer_traffic SET online=NULL WHERE peer_id=%s', (peer['id'],))
                await conn.execute('UPDATE tt_peers SET present=true,credential_generation=%s WHERE id=%s',
                                   (credential['credential_generation'], peer['id']))
                await conn.execute('DELETE FROM tt_tombstones WHERE peer_id=%s', (peer['id'],))
            password = self.vault.decrypt(self._credential_context(user_id, credential['credential_generation']),
                                          credential['encrypted_password'])
            clients.append(TrustTunnelCredential(peer_id=peer['id'], user_uuid=user_id,
                username=credential['username'], password=password, credential_generation=credential['credential_generation']))
            accepted.add(user_id)
        for peer in await rows(conn, 'SELECT * FROM tt_peers WHERE deployment_id=%s AND present', (deployment['id'],)):
            if peer['user_id'] not in accepted:
                await conn.execute('UPDATE tt_peers SET present=false WHERE id=%s', (peer['id'],))
                await conn.execute('''INSERT INTO tt_tombstones(peer_id,credential_generation) VALUES(%s,%s)
                    ON CONFLICT(peer_id) DO UPDATE SET credential_generation=EXCLUDED.credential_generation,
                    acknowledged_at=NULL,created_at=now()''', (peer['id'], peer['credential_generation']))
        current = self._decrypt_desired(deployment) if deployment['encrypted_desired'] else None
        candidate = TrustTunnelDesired(deployment_id=deployment['id'], node_id=node['id'],
            revision=current.revision if current else deployment['next_revision'], profile=local, clients=clients)
        if current and trusttunnel_digest(current) == trusttunnel_digest(candidate):
            return
        desired = candidate.model_copy(update={'revision':deployment['next_revision']})
        digest = trusttunnel_digest(desired)
        encrypted = self.vault.encrypt(self._desired_context(deployment['id'], desired.revision),
                                      json.dumps(wire_payload(desired), separators=(',', ':'), ensure_ascii=False))
        await conn.execute('''UPDATE tt_deployments SET encrypted_desired=%s,desired_digest=%s,
            next_revision=next_revision+1 WHERE id=%s''', (encrypted, digest, deployment['id']))
        await conn.execute('''INSERT INTO tt_revisions(deployment_id,revision,digest,encrypted_desired)
            VALUES(%s,%s,%s,%s)''', (deployment['id'], desired.revision, digest, encrypted))

    async def _poll_traffic(self, conn):
        """Read the outgoing runtime before changes to credentials or ingress.

        TT_RECONCILE_LOCK_ID serializes writers. Bound the entire poll, without
        holding TT_LOCK_ID across telemetry calls or affecting readiness.
        """
        poll = getattr(self.agents, 'trusttunnel_traffic', None)
        if poll is None:
            return
        deployments = await rows(conn, '''SELECT d.id,n.registration FROM tt_deployments d
            JOIN awg_nodes n ON n.id=d.node_id WHERE d.encrypted_desired IS NOT NULL''')
        limit = asyncio.Semaphore(8)
        snapshots = []

        async def fetch(row):
            async with limit:
                try:
                    snapshot = await poll(NodeRegistration.model_validate(row['registration']), row['id'])
                    if snapshot is not None and snapshot.deployment_id == row['id']:
                        snapshots.append(snapshot)
                except Exception:
                    # Optional statistics must never suppress lifecycle changes.
                    return

        try:
            async with asyncio.timeout(2):
                await asyncio.gather(*(fetch(row) for row in deployments))
        except TimeoutError:
            pass
        for snapshot in snapshots:
            try:
                async with conn.transaction():
                    await self._record_traffic(conn, snapshot)
            except Exception as failure:
                log.warning('trusttunnel traffic storage failed error=%s', type(failure).__name__)

    async def _record_traffic(self, conn, snapshot):
        now = datetime.now(timezone.utc)
        observed = snapshot.observed_at
        if not now - timedelta(seconds=self.settings.ready_max_age) <= observed <= now + timedelta(seconds=5):
            return
        deployment, epoch = snapshot.deployment_id, snapshot.runtime_epoch
        latest = await one(conn, '''SELECT runtime_epoch,observed_at FROM tt_traffic_epochs
            WHERE deployment_id=%s ORDER BY observed_at DESC LIMIT 1''', (deployment,))
        if latest and observed <= latest['observed_at']:
            return
        if latest and latest['runtime_epoch'] == epoch:
            await conn.execute('''UPDATE tt_traffic_epochs SET observed_at=%s
                WHERE deployment_id=%s AND runtime_epoch=%s''', (observed, deployment, epoch))
        elif not await one(conn, '''INSERT INTO tt_traffic_epochs VALUES(%s,%s,%s)
                ON CONFLICT DO NOTHING RETURNING runtime_epoch''', (deployment, epoch, observed)):
            return  # retired epoch
        # The agent reports absolute counters. Keep a high-water mark within
        # each runtime and add only its positive deltas to lifetime totals.
        await conn.execute('''
            WITH samples AS (
                SELECT s.*, t.last_activity_at, t.rx_total, t.tx_total,
                       COALESCE(t.rx_bytes,0) AS old_rx, COALESCE(t.tx_bytes,0) AS old_tx,
                       t.runtime_epoch IS DISTINCT FROM %s AS restarted
                FROM jsonb_to_recordset(%s) AS s(peer_id uuid, credential_generation integer,
                    sessions numeric, rx_bytes numeric, tx_bytes numeric)
                JOIN tt_peers p ON p.id=s.peer_id AND p.credential_generation=s.credential_generation
                LEFT JOIN tt_peer_traffic t ON t.peer_id=p.id
                WHERE p.deployment_id=%s
            ), deltas AS (
                SELECT *, CASE WHEN restarted THEN rx_bytes ELSE greatest(rx_bytes-old_rx,0) END AS rx,
                          CASE WHEN restarted THEN tx_bytes ELSE greatest(tx_bytes-old_tx,0) END AS tx
                FROM samples
            )
            INSERT INTO tt_peer_traffic(peer_id,runtime_epoch,credential_generation,observed_at,
                online,last_activity_at,rx_bytes,tx_bytes,rx_total,tx_total)
            SELECT peer_id,%s,credential_generation,%s,sessions>0,
                   CASE WHEN sessions>0 OR rx+tx>0 THEN %s ELSE last_activity_at END,
                   CASE WHEN restarted THEN rx ELSE old_rx+rx END,
                   CASE WHEN restarted THEN tx ELSE old_tx+tx END,
                   COALESCE(rx_total,0)+rx,COALESCE(tx_total,0)+tx FROM deltas
            ON CONFLICT (peer_id) DO UPDATE SET
                runtime_epoch=excluded.runtime_epoch, credential_generation=excluded.credential_generation,
                observed_at=excluded.observed_at, online=excluded.online, last_activity_at=excluded.last_activity_at,
                rx_bytes=excluded.rx_bytes, tx_bytes=excluded.tx_bytes,
                rx_total=excluded.rx_total, tx_total=excluded.tx_total
        ''', (epoch, Jsonb([p.model_dump(mode='json') for p in snapshot.peers]), deployment, epoch, observed, observed))

    async def reconcile(self, snapshot):
        """Use the authoritative cache committed by the existing controller.

        Persist all snapshots before sending them. Initial certificate issuance is
        reported APPLYING; it is polled later, never awaited until certificate ready.
        The supplied snapshot is a reconcile trigger, never an override of newer
        cache facts. Cache lifecycle writes use the same TT serialization lock.
        """
        async with self.db.connect(autocommit=True) as conn:
            # Coalesce duplicate reconciles, but queue the winner behind active
            # subscription readers so a busy gateway cannot starve polling.
            acquired = await one(conn, 'SELECT pg_try_advisory_lock(%s) AS acquired', (TT_RECONCILE_LOCK_ID,))
            if not acquired['acquired']:
                return
            delivery_lock = False
            try:
                await self._poll_traffic(conn)
                async with conn.transaction():
                    await conn.execute('SELECT pg_advisory_xact_lock(%s)', (TT_LOCK_ID,))
                    snapshot = {row['id']:User.model_validate(row['upstream']) for row in
                        await rows(conn, 'SELECT id,upstream FROM awg_users WHERE NOT deleted')}
                    nodes = await rows(conn, 'SELECT * FROM awg_nodes')
                    for record in await rows(conn, 'SELECT active FROM tt_profiles WHERE active IS NOT NULL'):
                        profile = TrustTunnelProfile.model_validate(record['active'])
                        for node in nodes:
                            existing = await one(conn, 'SELECT id FROM tt_deployments WHERE profile_id=%s AND node_id=%s',
                                                 (profile.profile_id, node['id']))
                            if node['id'] in profile.node_ids or existing:
                                await self._desired(conn, profile, node, snapshot)
                    # Downgrade at commit without a gap for lifecycle writers.
                    # Readers can check the committed revision and fresh READY
                    # state while delivery waits for agents on other nodes.
                    await conn.execute('SELECT pg_advisory_lock_shared(%s)', (TT_LOCK_ID,))
                    delivery_lock = True
                for deployment in await rows(conn, '''SELECT d.*,n.registration FROM tt_deployments d
                    JOIN awg_nodes n ON n.id=d.node_id WHERE d.encrypted_desired IS NOT NULL'''):
                    await self._deliver(conn, deployment)
            finally:
                if delivery_lock:
                    await conn.execute('SELECT pg_advisory_unlock_shared(%s)', (TT_LOCK_ID,))
                await conn.execute('SELECT pg_advisory_unlock(%s)', (TT_RECONCILE_LOCK_ID,))

    async def readiness_loop(self):
        # Independent of the upstream snapshot and the delivery queue. A
        # backlog of offline agents must not postpone the next round forever.
        interval = min(30, self.settings.ready_max_age / 3)
        while True:
            try:
                async with asyncio.timeout(interval):
                    await self.refresh_readiness()
            except TimeoutError:
                pass
            except Exception as failure:
                log.warning('trusttunnel readiness failed error=%s', type(failure).__name__)
            await asyncio.sleep(interval)

    async def refresh_readiness(self):
        # No lifecycle locks or open transactions during remote calls. xmin
        # identifies the exact committed status row seen before polling.
        # The registration is checked separately, ignoring unrelated AWG writes.
        async with self.db.connect() as conn:
            targets = await rows(conn, """
                SELECT d.id,d.xmin::text AS deployment_version,n.registration,
                       r.xmin::text AS resource_version,r.capabilities IS NOT NULL AS managed
                FROM tt_deployments d JOIN awg_nodes n ON n.id=d.node_id
                LEFT JOIN node_resources r ON r.node_id=d.node_id
                WHERE d.last_error_code IS NULL AND d.actual IS NOT NULL
                  AND d.desired_digest=d.actual->>'applied_digest'
                ORDER BY d.id
            """)
        limit = asyncio.Semaphore(8)

        async def probe(target, ingress):
            async with limit:
                if not ingress:
                    self._probe_offset += 1
                try:
                    async with asyncio.timeout(3):
                        await self._refresh_observation(target, ingress)
                except (AgentError, TimeoutError):
                    # An unreachable node cannot extend or erase prior evidence.
                    pass
                except Exception as failure:
                    log.warning('trusttunnel observation failed error=%s', type(failure).__name__)

        # Rotate the starting point if a large fleet exceeds the round budget.
        if not targets:
            return
        start = self._probe_offset % len(targets)
        self._probe_offset = start
        seen_nodes = set()
        async with asyncio.TaskGroup() as tasks:
            for target in targets[start:] + targets[:start]:
                tasks.create_task(probe(target, False))
                node = target['registration']['node_id']
                if target['managed'] and node not in seen_nodes:
                    seen_nodes.add(node)
                    tasks.create_task(probe(target, True))

    async def _refresh_observation(self, target, ingress):
        registration = NodeRegistration.model_validate(target['registration'])
        if not registration.enabled:
            return
        if ingress:
            actual = await self.agents.node_state(registration)
            if actual.node_id != registration.node_id:
                return
            identity, version = registration.node_id, target['resource_version']
            update = 'UPDATE node_resources SET actual=%s,last_seen_at=now() WHERE node_id=%s'
        else:
            actual = await self.agents.trusttunnel_state(registration, target['id'])
            if actual.deployment_id != target['id']:
                return
            identity, version = target['id'], target['deployment_version']
            update = 'UPDATE tt_deployments SET actual=%s,last_seen_at=now() WHERE id=%s'
        now = datetime.now(timezone.utc)
        if not now - timedelta(seconds=self.settings.ready_max_age) <= actual.observed_at <= now + timedelta(seconds=5):
            return
        # Save negative observations too. Never clear delivery errors, advance
        # intent, acknowledge removals or replace a concurrent writer's result.
        async with self.db.connect() as conn:
            await conn.execute(update + """
                AND xmin::text=%s AND (actual IS NULL OR (actual->>'observed_at')::timestamptz < %s)
                AND EXISTS (SELECT 1 FROM awg_nodes WHERE id=%s AND registration=%s)
            """, (Jsonb(actual.model_dump(mode='json')), identity, version, actual.observed_at,
                  registration.node_id, Jsonb(target['registration'])))

    async def reconcile_cached(self):
        """Use only known cache facts during outages; absence is never inferred."""
        # Cache is read only after reconcile owns TT_LOCK_ID. Reading it here
        # would let an older ACTIVE snapshot race a newer authoritative revoke.
        await self.reconcile(None)

    async def _deliver(self, conn, deployment):
        registration = NodeRegistration.model_validate(deployment['registration'])
        try:
            desired = self._decrypt_desired(deployment)
            if self.resources is not None:
                try:
                    await self.resources.ensure(conn, registration)
                except AgentError as failure:
                    # A disabled snapshot only removes access; ingress failure must
                    # not block revocation. Enabled snapshots retain path authority.
                    if desired.profile.enabled and (failure.reason not in {'PORT_IN_USE','INGRESS_UNAVAILABLE','BACKEND_NOT_READY'} or not await self.resources.existing_path(conn,desired,'trusttunnel')):
                        raise
            # A single failed read need not withdraw a healthy deployment.
            # Only repeat read-only calls. Never replay a validation or apply.
            try:
                await self._capabilities(registration)
                actual = await self.agents.trusttunnel_state(registration, deployment['id'])
            except AgentError as failure:
                if failure.reason not in {'AGENT_TIMEOUT', 'AGENT_UNREACHABLE', 'AGENT_REFUSED'}:
                    raise
                try:
                    async with asyncio.timeout(3):
                        await self._capabilities(registration)
                        actual = await self.agents.trusttunnel_state(registration, deployment['id'])
                except TimeoutError:
                    raise AgentError(reason='AGENT_TIMEOUT') from None
            if actual.deployment_id != desired.deployment_id:
                raise AgentError('Deployment identity mismatch')
            # accepted initial issuance must be polled, not reapplied each period.
            accepted = actual.desired_revision == desired.revision and actual.state.value == 'APPLYING'
            matching = actual.applied_revision == desired.revision and actual.applied_digest == deployment['desired_digest']
            if not accepted and not matching:
                result = await self.agents.trusttunnel_validate(registration, desired)
                if (not result.valid or result.revision != desired.revision or
                        result.digest != deployment['desired_digest']):
                    raise AgentError('TrustTunnel desired invalid', 'TRUSTTUNNEL_INVALID')
                actual = await self.agents.trusttunnel_apply(registration, desired, actual.applied_revision)
                if actual.deployment_id != desired.deployment_id:
                    raise AgentError('Deployment identity mismatch')
            if self.resources is not None:
                await self.resources.refresh(conn, registration)
            # A newer health observation can land during ingress refresh.
            saved = await conn.execute('''UPDATE tt_deployments SET actual=%s,last_seen_at=now(),last_error_code=NULL
                WHERE id=%s AND (last_seen_at IS NOT DISTINCT FROM %s OR
                    (actual->>'observed_at')::timestamptz < %s)''',
                (Jsonb(actual.model_dump(mode='json')), deployment['id'], deployment['last_seen_at'], actual.observed_at))
            if not saved.rowcount:
                return
            if actual.applied_revision == desired.revision and actual.applied_digest == deployment['desired_digest']:
                await conn.execute('''UPDATE tt_tombstones SET acknowledged_at=now() WHERE acknowledged_at IS NULL
                    AND peer_id IN (SELECT id FROM tt_peers WHERE deployment_id=%s AND NOT present)''', (deployment['id'],))
        except asyncio.CancelledError:
            raise
        except Exception as failure:
            code = getattr(failure, 'reason', 'TRUSTTUNNEL_RECONCILE_FAILED')
            # Secrets and transport exception strings never enter errors/metadata.
            await conn.execute('UPDATE tt_deployments SET last_error_code=%s WHERE id=%s', (code, deployment['id']))

    def _publishable(self, row, desired, actual, active, registration, now):
        if (not row['last_seen_at'] or row['last_error_code'] or not registration.enabled or
                not active.enabled or desired.node_id not in active.node_ids or desired.profile != active or
                now-row['last_seen_at'] > timedelta(seconds=self.settings.ready_max_age) or
                now-actual.observed_at > timedelta(seconds=self.settings.ready_max_age) or
                actual.observed_at > now+timedelta(seconds=5)):
            return False
        return (actual.state.value == 'READY' and actual.healthy and
            actual.desired_revision == desired.revision and actual.applied_revision == desired.revision and
            actual.applied_digest == trusttunnel_digest(desired) and
            actual.certificate_environment == 'production' and actual.certificate_generation >= 1 and
            actual.certificate_state in {'VALID','RENEWING','ERROR'} and actual.not_after is not None and
            actual.not_after > now and actual.fingerprint is not None and
            actual.fingerprint == actual.served_fingerprint)

    async def material(self, token, *, native_format=None):
        if native_format not in {None, 'deeplink', 'toml', 'all'}:
            raise ValueError('Unknown export format')
        user = await self.upstream.by_short_uuid(token)
        if user is None:
            return None
        return await self._material_for_user(user, native_format=native_format)

    async def export_peer(self, peer_id, format):
        """Explicit authenticated admin export, with authoritative lifecycle lookup."""
        if format not in {'deeplink','toml'}:
            raise ValueError('Unknown export format')
        async with self.db.connect() as conn:
            record = await one(conn, '''SELECT u.id,u.upstream FROM tt_peers p
                JOIN awg_users u ON u.id=p.user_id WHERE p.id=%s AND p.present AND NOT u.deleted''', (peer_id,))
        if not record:
            raise ValueError('Peer unavailable')
        user = await self.upstream.user(record['upstream'].get('upstream_id') or str(record['id']))
        if user is None or user.user_uuid != record['id']:
            raise ValueError('Peer unavailable')
        material = await self._material_for_user(user, native_format=format, peer_id=peer_id)
        if not material.entries:
            raise ValueError('Peer unavailable')
        entry = material.entries[0]
        content = entry.native_deeplink if format == 'deeplink' else entry.native_toml
        if content is None:
            raise AgentError('Export unavailable')
        return TrustTunnelExportResponse(peer_id=peer_id, format=format, content=content)

    async def _material_candidates(self, conn, user, peer_id):
        """Caller holds TT_LOCK_ID; no network I/O in this read phase."""
        candidates = []
        stored = await one(conn, 'SELECT * FROM awg_users WHERE id=%s AND NOT deleted', (user.user_uuid,))
        credential = await one(conn, 'SELECT * FROM tt_credentials WHERE user_id=%s', (user.user_uuid,))
        if not stored or not credential:
            return []
        cached_user = User.model_validate(stored['upstream'])
        for row in await rows(conn, '''SELECT d.*,p.id AS peer_id,p.credential_generation AS peer_generation,
            n.registration,f.active FROM tt_peers p JOIN tt_deployments d ON d.id=p.deployment_id
            JOIN awg_nodes n ON n.id=d.node_id JOIN tt_profiles f ON f.id=d.profile_id
            WHERE p.user_id=%s AND p.present ORDER BY p.id''', (user.user_uuid,)):
            if peer_id is not None and row['peer_id'] != peer_id:
                continue
            if not row['encrypted_desired'] or not row['actual'] or not row['active']:
                continue
            desired = self._decrypt_desired(row)
            actual = TrustTunnelActual.model_validate(row['actual'])
            active = TrustTunnelProfile.model_validate(row['active'])
            registration = NodeRegistration.model_validate(row['registration'])
            if self.resources is not None and not await self.resources.publishable(conn, desired.node_id,
                    desired.deployment_id, active.endpoint.port, 'trusttunnel'):
                log.info('trusttunnel material skipped reason=ingress')
                continue
            if not self._publishable(row, desired, actual, active, registration, datetime.now(timezone.utc)):
                reason = 'delivery-error' if row['last_error_code'] else 'readiness'
                log.info('trusttunnel material skipped reason=%s', reason)
                continue
            if (not eligible(user, active.access.squad_ids, active.access.user_ids,
                                 int(stored['usage']), self.settings.quota_policy) or
                    not eligible(cached_user, active.access.squad_ids, active.access.user_ids,
                                 int(stored['usage']), self.settings.quota_policy)):
                log.info('trusttunnel material skipped reason=access')
                continue
            peer = next((client for client in desired.clients if client.peer_id == row['peer_id'] and
                         client.user_uuid == user.user_uuid and
                         client.credential_generation == credential['credential_generation'] and
                         client.username == credential['username']), None)
            if peer is None or row['peer_generation'] != credential['credential_generation']:
                continue
            password = self.vault.decrypt(self._credential_context(user.user_uuid, credential['credential_generation']),
                                          credential['encrypted_password'])
            if not secrets.compare_digest(peer.password.get_secret_value(), password):
                continue
            entry = TrustTunnelSubscriptionEntry(profile_id=active.profile_id,
                node_id=desired.node_id, peer_id=peer.peer_id, name=active.name, endpoint=active.endpoint,
                tls_server_name=active.tls.domain, username=credential['username'], password=password,
                credential_generation=credential['credential_generation'])
            # Identity, generation, desired digest and served certificate must still
            # match when the remote export finishes.
            candidates.append((entry, registration, desired.deployment_id, row['desired_digest'],
                               actual.certificate_generation, actual.fingerprint))
        return candidates

    async def _material_for_user(self, user, *, native_format=None, peer_id=None):
        async with self.db.connect() as conn:
            await conn.execute('SELECT pg_advisory_xact_lock_shared(%s)', (TT_LOCK_ID,))
            candidates = await self._material_candidates(conn, user, peer_id)
        if not native_format or not candidates:
            return TrustTunnelMaterial(user_uuid=user.user_uuid, entries=[c[0] for c in candidates])

        # Network calls must not hold TT_LOCK_ID: otherwise a slow node/renewal
        # can block every subscription and lifecycle update. Bound the total
        # export time, not ten seconds per profile, and keep successful formats.
        formats = ('deeplink', 'toml') if native_format == 'all' else (native_format,)
        limit = asyncio.Semaphore(8)

        async def export(candidate, format):
            entry, registration, deployment_id, *_ = candidate
            async with limit:
                exported = await self.agents.trusttunnel_export(registration, deployment_id, entry.peer_id, format)
            if exported.peer_id != entry.peer_id or exported.format != format:
                raise AgentError('Export identity mismatch')
            return exported.content

        tasks = {asyncio.create_task(export(candidate, format)): (candidate[0].peer_id, format)
                 for candidate in candidates for format in formats}
        native = {}
        try:
            done, pending = await asyncio.wait(tasks, timeout=10)
            for task in done:
                identifier, format = tasks[task]
                try:
                    content = task.result()
                except Exception as failure:
                    log.warning('trusttunnel export format=%s failed error=%s', format, type(failure).__name__)
                    continue
                native.setdefault(identifier, {})['native_'+format] = content
            if pending:
                log.warning('trusttunnel export timed_out=%d', len(pending))
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        # Re-read all publication gates under the same lifecycle lock. Never
        # publish an export from a revoked user, rotated credential, changed
        # revision, expired/changed certificate or no-longer-ready ingress.
        previous = {candidate[0].peer_id: candidate for candidate in candidates}
        output = []
        async with self.db.connect() as conn:
            await conn.execute('SELECT pg_advisory_xact_lock_shared(%s)', (TT_LOCK_ID,))
            for candidate in await self._material_candidates(conn, user, peer_id):
                entry = candidate[0]
                if previous.get(entry.peer_id) == candidate:
                    entry = entry.model_copy(update=native.get(entry.peer_id, {}))
                output.append(entry)
        return TrustTunnelMaterial(user_uuid=user.user_uuid, entries=output)

    async def profiles(self):
        async with self.db.connect() as conn:
            return {'items':await rows(conn, 'SELECT * FROM tt_profiles ORDER BY id')}

    async def status(self, profile_id=None):
        async with self.db.connect() as conn:
            return {'items':await rows(conn, '''SELECT id,profile_id,node_id,actual,last_seen_at,last_error_code
                FROM tt_deployments WHERE (%s::uuid IS NULL OR profile_id=%s) ORDER BY id''', (profile_id,profile_id))}

    async def peers(self, profile_id=None):
        async with self.db.connect() as conn:
            return {'items':await rows(conn, '''SELECT p.*,d.node_id,d.profile_id,c.username AS credential_username,
                u.upstream->>'username' AS username,u.upstream->>'status' AS user_status,u.deleted AS user_deleted,
                stats.rx_total,stats.tx_total,stats.last_activity_at,
                CASE WHEN p.present AND NOT u.deleted AND stats.credential_generation=p.credential_generation
                    AND stats.credential_generation=c.credential_generation
                    AND stats.observed_at >= now() - make_interval(secs => %s)
                    AND stats.observed_at=latest.observed_at AND stats.runtime_epoch=latest.runtime_epoch
                    THEN stats.online END AS online,
                (t.peer_id IS NOT NULL AND t.acknowledged_at IS NULL) AS removal_pending
                FROM tt_peers p JOIN tt_deployments d ON d.id=p.deployment_id
                JOIN awg_users u ON u.id=p.user_id JOIN tt_credentials c ON c.user_id=p.user_id
                LEFT JOIN tt_peer_traffic stats ON stats.peer_id=p.id
                LEFT JOIN LATERAL (SELECT runtime_epoch,observed_at FROM tt_traffic_epochs
                    WHERE deployment_id=d.id ORDER BY observed_at DESC LIMIT 1) latest ON true
                LEFT JOIN tt_tombstones t ON t.peer_id=p.id
                WHERE (%s::uuid IS NULL OR d.profile_id=%s)
                AND (NOT u.deleted OR (t.peer_id IS NOT NULL AND t.acknowledged_at IS NULL)) ORDER BY p.id''',
                (self.settings.ready_max_age,profile_id,profile_id))}
