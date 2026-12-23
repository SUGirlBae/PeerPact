# Cloudflare Worker relay facade (lab prototype)

This is a stateless HTTPS reverse proxy for a **running PeerPact relay**.
It is not an independent or durable relay, does not store messages, does not
pair peers, and cannot access a private VPS address by itself. No personal
hostnames, tokens, account IDs or API keys are included. The implementation
has mock tests; production Worker WebSocket and reconnect behavior are not yet
verified.

## Deployment (manual, free plan only)

1. Run the existing PeerPact relay with persistent local state
   (`PEERPACT_RELAY_STATE_DIR`), signed peer authentication (enabled by the
   relay's main executable), and where appropriate its existing bearer token
   configured securely (`PEERPACT_RELAY_TOKEN`). Do not expose management,
   SSH or the node MCP API. Upstream must be a public HTTPS **relay-only**
   origin; TLS verification stays on. Prefer a named Cloudflare Tunnel with
   a controlled domain pointing only to the relay port. A Quick Tunnel may
   be used for a short lab with no uptime guarantees, but its URL changes.
2. In a Workers Free account create a Worker with the supplied
   `worker.mjs` module, or from this directory use an already installed,
   reviewed Wrangler CLI: `wrangler deploy --config wrangler.toml`. Do
   not enroll in a paid plan or add billable bindings. The generic template
   opts out of Worker observability and preview URLs. If deploying through
   the dashboard, explicitly check these settings rather than assuming they
   apply.
3. Set the Worker secret `RELAY_UPSTREAM` through the dashboard's secret
   binding or `wrangler secret put RELAY_UPSTREAM --config wrangler.toml`.
   Enter only the controlled HTTPS origin (no path, query, credentials,
   local/IP literals, or nonstandard port). Do not paste its value into
   source or output. The Worker fails closed before the secret is set.
   Rotating a tunnel only changes this upstream binding; it does not alter
   the externally advertised Worker hostname. A secret redeploy can
   interrupt open sessions. Never forward to the Worker itself or configure
   a circular route. DNS/ownership and public reachability must be checked
   by the operator; lexical URL validation is not DNS authorization.
4. Validate the stable workers.dev URL: GET /health; unsigned/missing/wrong
   authentication must still be refused by the upstream; signed register,
   submit, drain and ack; WebSocket upgrade and signed frame/ack; restart,
   replay and cross-project refusal. Verify 404 for node/management paths.
   Do not change existing signed peer routes without user authorization.
   Test the actual desktop client User-Agent against workers.dev BIC.
   Roll back the Worker deployment independently if checks fail.

The facade uses the exact six routes from the current relay Axum router.
Its origin is fixed by local deployment configuration, not any request
field. Relay signature query/body/headers are forwarded unchanged. No
credentials are injected; the upstream remains responsible for authorization.
Redirects are refused, cache is disabled and cookies and spoofable routing
headers are dropped. HTTP errors are propagated; no health success is
fabricated. WebSocket upgrade response is passed through, unbuffered.

## Availability / limits

Workers Free has 100,000 inbound requests/account/day (resets 00:00 UTC).
A WebSocket upgrade counts as a request; frames don't count as additional
Worker requests. HTTP polling, retries and health checks do count. For
50 nodes, an average one HTTP request/minute/node already uses 72,000
requests/day, before other traffic. (This is arithmetic, not load-test
evidence.) Do not implement aggressive polling; preserve the existing
WebSocket-first approach and backoff. Free quota is shared account-wide;
an exhausted quota affects availability. The Worker does not create origin
redundancy or protect against a stopped relay or lost tunnel. The upstream
must enforce its payload, mailbox, trust, rate and retention limits. Platform
request/body/time and connection limits also apply. Do not turn on paid
overflow. For public production relay service, evaluate legitimate abuse
controls (without weakening signed protocol), token/tenant admission policy,
monitoring, persistence, uptime and recovery separately. No private content
is intentionally logged by this script; Cloudflare can process network and
URL metadata. Current WS query may carry short-lived signature material,
so avoid full-request URL logging at every hop and prefer signed headers when
protocol support allows. E2EE remains PeerPact's responsibility.

Official Cloudflare references:
- [Workers free limits](https://developers.cloudflare.com/workers/platform/limits/)
- [Workers pricing and WebSocket accounting](https://developers.cloudflare.com/workers/platform/pricing/)
- [workers.dev routing and BIC](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/)
- [WebSocket API](https://developers.cloudflare.com/workers/examples/websockets/)
- [Request redirect handling](https://developers.cloudflare.com/workers/runtime-apis/request/)
- [Temporary vs named tunnels](https://developers.cloudflare.com/workers/wrangler/commands/tunnel/)
- [Custom domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)

## Future product default (not implemented)

A developer-operated vetted relay URL may be offered via versioned public
release metadata `default_relay_url` (an HTTPS origin, no credentials).
It is distinct from lab deployment config. No actual default URL is set here.
Explicit onboarding should display the operator/privacy and availability
tradeoffs, and support three explicit choices: hosted/default relay,
user-defined/self-hosted relay, or relay disabled (direct-only P2P). User
explicitly saved choices must survive upgrade. A missing/malformed/unavailable
default is not authority to select another network route. Never auto-fallback
to an unapproved third-party relay, replace a peer's signed authenticated
route, silently re-pair, or send project data to the developer-hosted relay
when the user selected direct-only/self-hosted. Route changes require the
existing authenticated signed route mechanism. Provide visible connection
status, explicit disconnect and self-host migration. No credentials or lab
addresses in release metadata, binaries, tests, or defaults.

Before enabling the default: audited relay-only origin, stable DNS, signed
versioned release metadata, actual 2+ independent machine two-way and WS
reconnect test, failure and offline behavior, project isolation/unauthorized
refusal, observed quotas and abuse controls. Do not present this stateless
proxy as proof of an operational hosted relay or SLA.
