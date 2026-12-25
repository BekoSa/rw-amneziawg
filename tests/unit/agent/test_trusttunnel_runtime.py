import tomllib
import threading
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from tests.unit.agent.test_trusttunnel import desired


def test_ingress_is_raw_tls_no_proxy_header_and_fail_closed():
    from awg_agent.trusttunnel_runtime import ingress_config
    config = ingress_config(14443, 80, 443)
    assert 'bind 0.0.0.0:14443' in config and 'bind 0.0.0.0:443' in config
    assert 'req.ssl_alpn acme-tls/1' in config
    assert 'req.ssl_alpn -m reg (^|,)h2(,|$)' in config
    assert '127.0.0.1:10443' in config and '127.0.0.1:10080' in config
    assert 'send-proxy' not in config and ' ssl ' not in config
    assert 'tcp-request content reject if WAIT_END' in config
    assert 'http-request return status 404' in config
    assert '127.0.0.1:9443' in config


def test_runtime_configs_parse_and_secrets_only_in_private_files(tmp_path):
    from awg_agent.trusttunnel_runtime import write_configuration
    config = desired()
    config.clients[0].password = 'secret"\\special' * 4
    bundle = {'certificate_path': tmp_path / 'cert.pem', 'key_path': tmp_path / 'key.pem'}
    files = write_configuration(tmp_path / 'config', config, bundle, allow_private=False)
    vpn = tomllib.loads(files['vpn'].read_text())
    assert vpn['listen_address'] == '0.0.0.0:9443'
    assert not vpn['allow_private_network_connections']
    clients = tomllib.loads(files['credentials'].read_text())['client']
    assert clients[0]['password'] == config.clients[0].password.get_secret_value()
    assert set(vpn['listen_protocols']) == {'http1', 'http2', 'quic'}
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in files.values())


def test_runtime_refuses_host_and_conflicting_transport(monkeypatch, tmp_path):
    from awg_agent.trusttunnel_runtime import TrustTunnelRuntime, validate_ports
    monkeypatch.delenv('TT_ISOLATED_RUNTIME', raising=False)
    with pytest.raises(RuntimeError, match='isolated Docker'):
        TrustTunnelRuntime(tmp_path)
    for port in (80, 8443, 9443, 10080, 10443):
        with pytest.raises(ValueError): validate_ports(port, 80, 443)


@pytest.mark.parametrize('auth_key', ['', 'requires-v2'])
def test_native_deeplink_uses_official_v1_serializer(monkeypatch, tmp_path, auth_key):
    from pathlib import Path
    from awg_agent.trusttunnel_runtime import TrustTunnelRuntime
    runtime = object.__new__(TrustTunnelRuntime)
    runtime.lock = threading.RLock()
    runtime.config = {'vpn': tmp_path / 'vpn.toml', 'hosts': tmp_path / 'hosts.toml'}
    @contextmanager
    def native_hosts():
        yield runtime.config['hosts']
    runtime.native_hosts = native_hosts
    calls = []
    config = ('skip_verification = false\nclient_random_auth_key = "' + auth_key + '"\n').encode()
    def run(argv, **kwargs):
        calls.append(argv)
        if argv[0] == 'trusttunnel_endpoint':
            assert argv[argv.index('--format')+1] == 'toml'
            return SimpleNamespace(stdout=config)
        assert argv[:2] == ['python', '/usr/local/bin/trusttunnel-deeplink-v1.py']
        path = Path(argv[2])
        assert path.read_bytes() == config and path.stat().st_mode & 0o777 == 0o600
        return SimpleNamespace(stdout=b'tt://?AAEBAQ\n')
    monkeypatch.setattr('awg_agent.trusttunnel_runtime.subprocess.run', run)
    profile = desired()
    if auth_key:
        with pytest.raises(RuntimeError, match='native export failed'):
            runtime.export(profile, profile.clients[0], 'deeplink')
        assert len(calls) == 1
    else:
        assert runtime.export(profile, profile.clients[0], 'deeplink') == 'tt://?AAEBAQ'
        assert len(calls) == 2


def certificate_chain(include_key=False):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
    names = [x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
             for name in ('root', 'intermediate', 'vpn.example.com')]
    now = datetime.now(timezone.utc)
    certificates = []
    for index in range(3):
        issuer = max(0, index - 1)
        certificates.append(x509.CertificateBuilder().subject_name(names[index]).issuer_name(names[issuer])
            .public_key(keys[index].public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=index < 2, path_length=None), critical=True)
            .sign(keys[issuer], hashes.SHA256()))
    chain = [cert.public_bytes(serialization.Encoding.PEM) for cert in certificates]
    if include_key:
        chain.append(keys[-1].private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return chain


def test_native_chain_requires_verified_trusted_root_and_preserves_complete_chain(tmp_path):
    from awg_agent.trusttunnel_runtime import trusted_native_chain
    root, intermediate, leaf = certificate_chain()
    ca = tmp_path / 'ca.pem'
    ca.write_bytes(root)
    assert trusted_native_chain(leaf + intermediate, str(ca)) == leaf + intermediate + root
    assert trusted_native_chain(leaf + intermediate + root, str(ca)) == leaf + intermediate + root
    unrelated = tmp_path / 'other.pem'
    unrelated.write_bytes(certificate_chain()[0])
    with pytest.raises(ValueError, match='trusted root'):
        trusted_native_chain(leaf + intermediate, str(unrelated))
    with pytest.raises(ValueError):
        trusted_native_chain(leaf + certificate_chain()[1], str(ca))


def test_native_production_anchor_ignores_ambient_ca_override(tmp_path, monkeypatch):
    from awg_agent.trusttunnel_runtime import trusted_native_chain
    root, intermediate, leaf = certificate_chain()
    ca = tmp_path / 'system.pem'
    ca.write_bytes(root)
    unrelated = tmp_path / 'ambient.pem'
    unrelated.write_bytes(certificate_chain()[0])
    monkeypatch.setenv('SSL_CERT_FILE', str(unrelated))
    monkeypatch.setattr('awg_agent.trusttunnel_runtime.ssl.get_default_verify_paths',
                        lambda: SimpleNamespace(openssl_cafile=str(ca)))
    assert trusted_native_chain(leaf + intermediate) == leaf + intermediate + root


def test_native_hosts_augments_only_exporter_chain_and_removes_private_temp_files(tmp_path):
    from awg_agent.trusttunnel_runtime import TrustTunnelRuntime, write_configuration
    root, intermediate, leaf = certificate_chain()
    ca = tmp_path / 'ca.pem'
    ca.write_bytes(root)
    certificate = tmp_path / 'served.pem'
    certificate.write_bytes(leaf + intermediate)
    runtime = object.__new__(TrustTunnelRuntime)
    runtime.directory = tmp_path
    runtime.test_ca = str(ca)
    runtime.config = write_configuration(tmp_path / 'served', desired(),
        {'certificate_path': certificate, 'key_path': tmp_path / 'key.pem'})
    original = runtime.config['hosts'].read_bytes()
    with runtime.native_hosts() as path:
        host = tomllib.loads(path.read_text())['main_hosts'][0]
        exported_certificate = __import__('pathlib').Path(host['cert_chain_path'])
        assert exported_certificate.read_bytes() == leaf + intermediate + root
        assert exported_certificate.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
        assert host['private_key_path'] == str(tmp_path / 'key.pem')
        assert runtime.config['hosts'].read_bytes() == original
        assert certificate.read_bytes() == leaf + intermediate
    assert not path.exists() and not exported_certificate.exists()


def test_metrics_address_is_private_and_avoids_existing_listener(tmp_path):
    import socket
    from awg_agent.trusttunnel_runtime import write_configuration
    with socket.socket() as listener:
        listener.bind(('0.0.0.0', 0))
        files = write_configuration(tmp_path, desired(), {'certificate_path': 'crt', 'key_path': 'key'})
        metrics = tomllib.loads(files['vpn'].read_text())['metrics']
        assert metrics['per_client_metrics'] is True
        host, port = metrics['address'].split(':')
        assert host == '127.0.0.1' and int(port) != listener.getsockname()[1]


def test_tt_traffic_from_local_clients_is_sanitized_and_epoch_bound(tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from uuid import uuid4
    from fastapi.testclient import TestClient
    from awg_contracts import TrustTunnelApplyRequest, trusttunnel_digest
    from awg_agent.api import create_app
    from awg_agent.trusttunnel_runtime import TrustTunnelRuntime
    from tests.unit.agent.test_trusttunnel import service
    from tests.unit.agent.test_agent import service as awg_service

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == '/clients'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'[{"username":"opaque","ip":"192.0.2.1","sessions":2,'
                             b'"inbound":123,"outbound":456},{"username":"","sessions":1}]')

    awg = awg_service(tmp_path / 'awg')
    tt = service(tmp_path / 'tt')
    profile = desired()
    tt.apply(TrustTunnelApplyRequest(desired=profile))
    runtime = tt.runtime
    runtime.traffic = TrustTunnelRuntime.traffic.__get__(runtime)
    runtime.lock = threading.RLock()
    runtime.endpoint = SimpleNamespace(poll=lambda: None)
    runtime.desired_digest = trusttunnel_digest(profile)
    path = f'/v1/trusttunnel/deployments/{profile.deployment_id}/traffic'
    monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:1')
    try:
        with TestClient(create_app(awg, trusttunnel=tt)) as client:
            assert client.get(f'/v1/trusttunnel/deployments/{uuid4()}/traffic').status_code == 404
            with HTTPServer(('127.0.0.1', 0), Handler) as server:
                runtime.metrics_port = server.server_port
                server.timeout = 3
                worker = threading.Thread(target=server.handle_request)
                worker.start()
                response = client.get(path)
                worker.join()
            assert response.status_code == 200
            assert 'opaque' not in response.text and '192.0.2.1' not in response.text and 'secret' not in response.text
            assert response.json()['runtime_epoch'] == str(runtime.epoch)
            assert response.json()['peers'] == [dict(peer_id=str(profile.clients[0].peer_id),
                credential_generation=1, sessions=2, rx_bytes=456, tx_bytes=123)]
            for invalid in [[], [{'username': 'opaque', 'sessions': 'secret', 'inbound': 0, 'outbound': 0}]]:
                monkeypatch.setattr('awg_agent.trusttunnel_runtime.read_clients', lambda port: invalid)
                response = client.get(path)
                assert response.status_code == 503 and 'secret' not in response.text

            def restart(port):
                runtime.epoch = uuid4()
                return [dict(username='opaque', sessions=0, inbound=123, outbound=456)]

            monkeypatch.setattr('awg_agent.trusttunnel_runtime.read_clients', restart)
            assert client.get(path).status_code == 503
            runtime.desired_digest = 'a' * 64
            assert client.get(path).status_code == 503
    finally:
        tt.close()
        awg.close()
