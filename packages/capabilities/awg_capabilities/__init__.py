"""Client family registry. Format is never a capability claim: each family has its own renderer.

Families and evidence (checked 2026-09):
- mihomo: Mihomo core and apps built on it; `type: wireguard` + `amnezia-wg-option`, `version: 3` for AWG 3.1
  (https://github.com/MetaCubeX/mihomo/blob/v1.19.31/adapter/outbound/wireguard.go).
- throne: `wg://` link with `enable_amnezia` and AWG 2/3.1 query fields
  (https://github.com/throneproj/Throne/blob/1.3.1/src/configs/outbounds/wireguard.cpp).
- amneziavpn: `vpn://` key, AWG 2 and 3.1 (amnezia-client 5.0.3.0).
- incy: `amneziawg://<base64url .conf>#name` subscription lines, AWG 2 only (3.x not documented)
  (https://incy.gitbook.io/docs/docs-en/subscription-format).
- happ: documented protocols are VLESS/VMess/Shadowsocks/Socks5/Trojan/Hysteria2 only
  (https://www.happ.su/main/dev-docs/examples-of-links-and-parameters) - no AWG entry is added.
- generic: any other URI-list client gets the canonical `amneziawg://` line; unknown schemes are skipped
  by URI-list clients. YAML/JSON formats of other clients are never rewritten.
AmneziaVPN does not fetch subscriptions; it receives a `vpn://` key via the subscription page (/info).
"""
from dataclasses import dataclass
import re

from awg_contracts import ProtocolSpec

AWG2 = frozenset({('amneziawg-go-v3', '2')})
AWG31 = frozenset({('amneziawg-go-v3', '2'), ('amneziawg-go-v3', '3.1')})


@dataclass(frozen=True)
class ClientCapability:
    family: str
    renderer: str | None
    protocols: frozenset[tuple[str, str]]
    source: str

    def supports(self, protocol: ProtocolSpec) -> bool:
        return (self.renderer is not None and (protocol.adapter_id, protocol.version) in self.protocols
                and not protocol.required_features)


FAMILIES = {
    'mihomo': ClientCapability('mihomo', 'mihomo', AWG31, 'MetaCubeX/mihomo v1.19.31 adapter/outbound/wireguard.go'),
    'throne': ClientCapability('throne', 'throne', AWG31, 'throneproj/Throne 1.3.1 src/configs/outbounds/wireguard.cpp'),
    # INCY documents AWG 2 fields only (Jc..I5); AWG 3.1 support is not confirmed.
    # Explicit versioned subscription contract for the developing TrustTunnel One client.
    'trusttunnel-one': ClientCapability('trusttunnel-one', 'incy', AWG31, 'TrustTunnel One subscription contract v1; client implementation pending'),
    'incy': ClientCapability('incy', 'incy', AWG2, 'incy.gitbook.io subscription-format'),
    # AmneziaVPN >= 5.0.1.5 imports AWG 3.1 (awgProtocolKeys in 5.0.3.0); used for subscription-page keys.
    'amneziavpn': ClientCapability('amneziavpn', 'amneziavpn', AWG31, 'amnezia-client 5.0.3.0 importController.cpp'),
    'happ': ClientCapability('happ', None, frozenset(), 'happ.su dev-docs: no WireGuard/AmneziaWG'),
    'generic': ClientCapability('generic', 'incy', AWG2, 'amneziawg:// canonical line; ignored by clients without AWG'),
}

# Apps that embed the Mihomo core. Plain `Clash`, `ClashX`, `Stash` are legacy/other cores: never matched.
_MIHOMO = re.compile(r'mihomo|clash[.\- ]?meta|clashx[ ]meta|clash-verge|flclash|clash[- ]nyanpasu|koala[- ]clash', re.IGNORECASE)
_PREFIXED = [('throne', re.compile(r'throne/', re.IGNORECASE)), ('incy', re.compile(r'incy/', re.IGNORECASE)),
             ('happ', re.compile(r'happ/', re.IGNORECASE))]


# Mihomo core versions (MetaCubeX/mihomo adapter/outbound/wireguard.go): header ranges H1-H4 are strings
# since v1.19.14 (v1.19.13 and older reject "a-b" and fail the whole config), AWG 3 device since v1.19.30.
MIHOMO_MIN = {('amneziawg-go-v3', '2'): (1, 19, 14), ('amneziawg-go-v3', '3.1'): (1, 19, 30)}
_MIHOMO_CORE = re.compile(r'^(?:clash\.meta|mihomo)/v?(\d+)\.(\d+)\.(\d+)', re.IGNORECASE)


def mihomo_core(user_agent: str) -> tuple[int, int, int] | None:
    """Core version when the Mihomo core itself sends the request (default UA `clash.meta/v1.19.31`,
    also used for proxy-provider fetches). Apps (`clash-verge/…`, `FlClash/…`) do not reveal their core."""
    match = _MIHOMO_CORE.match(user_agent.strip())
    return tuple(int(part) for part in match.groups()) if match else None


def mihomo_core_supports(core: tuple[int, int, int] | None, protocol: ProtocolSpec) -> bool:
    """Unknown core: allowed, because it is only used inside a proxy-provider, where a parse error loses
    that provider and never the rest of the subscription."""
    minimum = MIHOMO_MIN.get((protocol.adapter_id, protocol.version))
    return minimum is not None and (core is None or core >= minimum)


def identify(user_agent: str) -> ClientCapability:
    agent = user_agent.strip()
    if trusttunnel_one_supported(agent):
        return FAMILIES['trusttunnel-one']
    for family, pattern in _PREFIXED:
        if pattern.match(agent):
            return FAMILIES[family]
    if _MIHOMO.search(agent):
        return FAMILIES['mihomo']
    return FAMILIES['generic']


def throne_trusttunnel_supported(user_agent: str) -> bool:
    """Official tt:// TLV import is available since Throne 1.3.0 (#1881).

    Evidence: throneproj/Throne 1.3.2 src/configs/outbounds/trusttunnel.cpp.
    Reject prereleases and partial/unverified versions rather than inferring from format.
    """
    match = re.fullmatch(r'Throne/v?(\d+)\.(\d+)\.(\d+)(?:\s+.*)?', user_agent.strip(), re.IGNORECASE)
    return match is not None and tuple(int(part) for part in match.groups()) >= (1, 3, 0)


def trusttunnel_one_supported(user_agent: str) -> bool:
    """An explicit versioned UA selects the planned native URI subscription contract."""
    return re.fullmatch(r'TrustTunnelOne/v?\d+\.\d+\.\d+(?:\s+.*)?', user_agent.strip(), re.IGNORECASE) is not None


def native_trusttunnel_supported(user_agent: str) -> bool:
    return throne_trusttunnel_supported(user_agent) or trusttunnel_one_supported(user_agent)


def trusttunnel_supported(user_agent: str) -> bool:
    """TT requires a known core; app and generic protocol names are insufficient.

    Evidence: MetaCubeX/mihomo v1.19.32 adapter/outbound/trusttunnel.go.
    Throne >=1.3.0 imports the official native link; generic clients require explicit downloads.
    """
    core = mihomo_core(user_agent)
    verified = re.fullmatch(r'(?:clash\.meta|mihomo)/v?\d+\.\d+\.\d+(?:\s+.*)?',
                            user_agent.strip(), re.IGNORECASE)
    return (verified is not None and core is not None and core >= (1, 19, 32)
            or native_trusttunnel_supported(user_agent))
