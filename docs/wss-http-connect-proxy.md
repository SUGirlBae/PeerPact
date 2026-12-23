# Explicit HTTP CONNECT proxy for WSS relays

Native PeerPact relay connections may use an administrator-configured standard
`http://host:port` CONNECT proxy. The relay URL remains `https://...` (WSS uses
the same origin). No change to relay identity, signed mailbox authentication,
TLS verification, or delivery/ACK protocol is required.

- For HTTPS/WSS, `HTTPS_PROXY` (or `https_proxy`) takes precedence over
  `ALL_PROXY` (or `all_proxy`); uppercase takes precedence when defined.
- `NO_PROXY`/`no_proxy` supports comma-separated domains, IPs, CIDRs and the
  wildcard using the same matcher as reqwest. Configure exemptions only as
  authorized by your network administrator.
- Optional HTTP proxy Basic authentication is sent exclusively to the proxy
  in the CONNECT request. The relay bearer, signing query and frames are
  sent only inside the verified TLS connection to the relay.
- The selected proxy is captured per transport and shared by HTTPS control
  requests and WSS upgrades. A proxy failure keeps the existing queued
  delivery/retry behavior; the client does not dial the origin directly.
- The whole WSS handshake (proxy dial, CONNECT, TLS and upgrade) remains
  bounded by the existing handshake timeout. Redirects remain disabled.
- This first implementation requires explicit `http://` proxies for secure
  relay destinations. HTTPS-to-proxy, SOCKS, PAC and OS-specific proxy
  discovery are not supported; unsupported or malformed selected proxy
  configuration fails closed. Plaintext HTTP/WS relay routes require an
  explicit NO_PROXY exemption or no selected proxy. Do not use a plaintext
  public relay for sensitive data.
- Without an explicit selected proxy, direct mode remains available as
  before. This feature is for networks that allow standard CONNECT, not to
  circumvent network restrictions.

Local mocked tests cover precedence, exemptions, invalid configuration,
credential isolation, CONNECT refusal, mandatory origin TLS, no direct
fallback, and a trusted test-only CA WSS tunnel delivering a frame and ACK.
A wrong hostname or untrusted CA is rejected. The synthetic test key is public
fixture material; the CA is never added to system trust. A real public proxy/WSS
deployment is not established by these tests.
