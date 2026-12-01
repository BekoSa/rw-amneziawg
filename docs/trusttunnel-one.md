# TrustTunnel One: subscription contract v1

Server delivery contract for a developing client (not a claim of released client interoperability).

- GET the user's existing HTTPS Remnawave subscription URL with `User-Agent: TrustTunnelOne/0.1.0` (any complete numeric X.Y.Z app version; optional whitespace-delimited platform suffix). Keep stock HWID/identity headers required by the operator.
- Accept `text/plain` URI lists or standard Base64 of the entire URI list (UTF-8). Unknown schemes must be skipped independently. Stock entries are preserved; never execute them.
- `tt://?<base64url>`: official TrustTunnel TLV v1 native link with endpoint, credentials and TLS verification settings. Do not ignore certificate verification.
- `amneziawg://<base64url without padding>#<percent-encoded name>`: decoded UTF-8 AWG .conf (Interface/Peer); AWG 2 and 3.1. Preserve all supported options, addresses, DNS, AllowedIPs, MTU and keepalive. Reject unsupported fields/versions instead of silently weakening security or switching protocol.
- A response may contain either protocol or both, or neither when the profile is not eligible or ready. No new authentication bypass: stock Remnawave status, HWID, squad, expiry, quota, node readiness and certificate gates apply.
- Client must use HTTPS verification, forbid unapproved redirects, store credentials in OS-protected storage and never log subscription URLs, links or decoded configs. Do not treat network errors as authoritative account revocation; follow the operator's entitlement rules. No client-side full-tunnel implementation is shipped by this gateway.
- Test URI and Base64 lists, both AWG versions, native TT v1, unknown/invalid entries, blocked stock responses, refresh/revocation and actual isolated connection for each protocol before claiming client support.
