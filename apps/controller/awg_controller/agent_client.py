import ssl
from urllib.parse import urlsplit
import httpx
from awg_contracts import AgentCapabilities, ActualDeployment, ApplyRequest, TrafficSnapshot, ValidationResult
from awg_contracts import (TrustTunnelActual, TrustTunnelApplyRequest, TrustTunnelValidationResult,
    TrustTunnelExportRequest, TrustTunnelExportResponse, TrustTunnelTrafficSnapshot, wire_payload)
from awg_contracts.managed_node import (NodeCapabilities, NodeActualState, NodeApplyRequest,
    NodeValidationResult, NODE_API_VERSION)


class AgentError(RuntimeError):
    """Agent call failed. `reason` is a fixed code safe to show to the operator (no addresses or secrets)."""
    def __init__(self, message='agent request failed', reason='AGENT_UNAVAILABLE'):
        super().__init__(message)
        self.reason = reason


def _causes(error):
    while error is not None:
        yield error
        error = error.__cause__ or error.__context__


def failure_reason(error: Exception) -> str:
    """Classify a transport failure so the TUI can say what to check."""
    if isinstance(error, httpx.TimeoutException):
        return 'AGENT_TIMEOUT'  # no answer: address, provider firewall, DOCKER-USER rule
    if isinstance(error, httpx.ConnectError):
        for cause in _causes(error):
            if isinstance(cause, ssl.SSLCertVerificationError):
                return 'AGENT_TLS_UNTRUSTED'  # node certificate not from this installation / other node ID
            if isinstance(cause, ssl.SSLError):
                return 'AGENT_TLS_FAILED'
            if isinstance(cause, ConnectionRefusedError):
                return 'AGENT_REFUSED'  # host answers, nothing listens on the management port
        return 'AGENT_UNREACHABLE'
    if isinstance(error, (httpx.ReadError, httpx.RemoteProtocolError)):
        return 'AGENT_REJECTED_CONTROLLER'  # connection closed by the Agent: node key from another Controller
    if isinstance(error, httpx.HTTPStatusError):
        return 'AGENT_HTTP_ERROR'
    return 'AGENT_BAD_RESPONSE'


class AgentClient:
    def __init__(self, settings):
        context = ssl.create_default_context(cafile=settings.agent_ca)
        context.load_cert_chain(settings.controller_cert, settings.controller_key)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.http = httpx.AsyncClient(verify=context, timeout=30, trust_env=False, follow_redirects=False)

    async def close(self):
        await self.http.aclose()

    async def request(self, registration, method, path, model, body=None, *, trusttunnel=False, legacy404=False):
        parsed = urlsplit(registration.management_url)
        if parsed.scheme != 'https' or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
            raise AgentError('invalid management origin')
        try:
            response = await self.http.request(method, registration.management_url.rstrip('/')+path,
                json=(wire_payload(body) if trusttunnel else body.model_dump(mode='json')) if body else None,
                extensions={'sni_hostname': f'{registration.node_id}.agents.awg.internal'})
            if legacy404 and response.status_code == 404:
                return None
            # ValidationResult intentionally has no API version fields.
            # Negotiate versions only for the strict, versioned node models.
            if model in (NodeCapabilities, NodeActualState) and response.is_success:
                payload = response.json()
                if payload.get('api_version') != NODE_API_VERSION or payload.get('protocol_version') != '1.0':
                    raise AgentError('Unsupported node API', 'UNSUPPORTED_NODE_API')
            if response.status_code == 404 and path.endswith('/state'):
                from uuid import UUID
                return model(deployment_id=UUID(path.split('/')[-2]))
            response.raise_for_status()
            return model.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as error:
            raise AgentError('agent request failed', failure_reason(error)) from None

    async def capabilities(self, registration):
        value = await self.request(registration, 'GET', '/v1/capabilities', AgentCapabilities)
        if value.node_id != registration.node_id:
            raise AgentError('agent identity mismatch', 'AGENT_IDENTITY_MISMATCH')
        return value

    async def node_capabilities(self, registration):
        value = await self.request(registration, 'GET', '/v1/node/capabilities', NodeCapabilities, legacy404=True)
        if value is not None and value.node_id != registration.node_id:
            raise AgentError('Node identity mismatch', 'AGENT_IDENTITY_MISMATCH')
        return value

    async def node_state(self, registration):
        value = await self.request(registration, 'GET', '/v1/node/state', NodeActualState)
        if value.node_id != registration.node_id:
            raise AgentError('Node identity mismatch', 'AGENT_IDENTITY_MISMATCH')
        return value

    async def node_validate(self, registration, desired):
        return await self.request(registration, 'POST', '/v1/node/validate', NodeValidationResult, desired)

    async def node_apply(self, registration, desired, expected):
        value = await self.request(registration, 'PUT', '/v1/node/apply', NodeActualState,
            NodeApplyRequest(desired=desired, expected_applied_revision=expected))
        if value.node_id != registration.node_id:
            raise AgentError('Node identity mismatch', 'AGENT_IDENTITY_MISMATCH')
        return value

    async def validate(self, registration, desired):
        return await self.request(registration,'POST',f'/v1/deployments/{desired.deployment_id}/validate',ValidationResult,desired)

    async def state(self, registration, deployment_id):
        value = await self.request(registration,'GET',f'/v1/deployments/{deployment_id}/state',ActualDeployment)
        if str(value.deployment_id) != str(deployment_id):
            raise AgentError('deployment identity mismatch')
        return value

    async def apply(self, registration, desired, expected):
        value = await self.request(registration,'PUT',f'/v1/deployments/{desired.deployment_id}/apply',ActualDeployment,
            ApplyRequest(desired=desired,expected_applied_revision=expected))
        if value.deployment_id != desired.deployment_id:
            raise AgentError('deployment identity mismatch')
        return value

    async def traffic(self, registration, deployment_id):
        value = await self.request(registration,'GET',f'/v1/deployments/{deployment_id}/traffic',TrafficSnapshot)
        if value.node_id != registration.node_id or str(value.deployment_id) != str(deployment_id):
            raise AgentError('traffic identity mismatch')
        return value

    async def trusttunnel_validate(self, registration, desired):
        return await self.request(registration, 'POST',
            f'/v1/trusttunnel/deployments/{desired.deployment_id}/validate',
            TrustTunnelValidationResult, desired, trusttunnel=True)

    async def trusttunnel_state(self, registration, deployment_id):
        value = await self.request(registration, 'GET',
            f'/v1/trusttunnel/deployments/{deployment_id}/state', TrustTunnelActual)
        if str(value.deployment_id) != str(deployment_id):
            raise AgentError('deployment identity mismatch')
        return value

    async def trusttunnel_apply(self, registration, desired, expected):
        value = await self.request(registration, 'PUT',
            f'/v1/trusttunnel/deployments/{desired.deployment_id}/apply', TrustTunnelActual,
            TrustTunnelApplyRequest(desired=desired, expected_applied_revision=expected), trusttunnel=True)
        if value.deployment_id != desired.deployment_id:
            raise AgentError('deployment identity mismatch')
        return value

    async def trusttunnel_export(self, registration, deployment_id, peer_id, format):
        value = await self.request(registration, 'POST',
            f'/v1/trusttunnel/deployments/{deployment_id}/export', TrustTunnelExportResponse,
            TrustTunnelExportRequest(peer_id=peer_id, format=format), trusttunnel=True)
        if value.peer_id != peer_id or value.format != format:
            raise AgentError('export identity mismatch')
        return value

    async def trusttunnel_traffic(self, registration, deployment_id):
        value = await self.request(registration, 'GET',
            f'/v1/trusttunnel/deployments/{deployment_id}/traffic', TrustTunnelTrafficSnapshot, legacy404=True)
        if value is not None and value.deployment_id != deployment_id:
            raise AgentError('deployment identity mismatch')
        return value
