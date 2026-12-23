# Opt-in external artifact authority (plugin-only prototype)

This source branch adds a manual PeerUI external plugin updater. It does not deploy a
release, sign production artifacts, update the Rust daemon/relay, or turn a Git
branch into a distribution channel. GitHub remains the default signed/attested
release path. External mode is a different, explicit release authority and does
not claim GitHub build provenance.

## Operator configuration

Set these only in the local sidecar's trusted launch environment, not a Board
message or request payload:

- `PEERPACT_UPDATE_SOURCE=external`
- `PEERPACT_EXTERNAL_UPDATE_MANIFEST_URL=https://updates.example.invalid/stable/manifest.json`
- `PEERPACT_EXTERNAL_RELEASE_ID=owner/PeerPact` (the externally signed authority identity)
- `PEERPACT_EXTERNAL_RELEASE_PUBKEY_FILE=/path/to/independently-pinned-ed25519-public.pem`

Use an independently authenticated public SPKI Ed25519 key. Do not upload the
private key to the update VPS, this repository or the application client. Sign
offline or in a secured release pipeline. Reusing a GitHub release key is not
required or recommended. HTTPS certificate validation remains mandatory; redirects,
HTTP, URL credentials/query/fragment and arbitrary per-asset URLs are refused.

A known installed version from the existing local signed release state is required
on the first external Check. A manually built installation with no release state
fails closed and needs an administrator-approved bootstrap/migration. After
successful external plugin Apply, the separate external plugin transaction ledger
under the install bin directory tracks that version; it does **not** claim that
the daemon or relay changed. Do not switch release authorities with an incomplete
transaction or while another installer is active.

## Catalog format and server layout

Serve exactly the following JSON fields, e.g. (placeholder values, not a usable signature):

```json
{
  "schemaVersion": 1,
  "repo": "owner/PeerPact",
  "tag": "v0.2.0",
  "commit": "<40 lowercase hex>",
  "manifestUrl": "https://updates.example.invalid/stable/manifest.json",
  "expiresAtMs": 0,
  "sha256sumsSha256": "<64 lowercase hex>",
  "signature": "<canonical base64 Ed25519 signature>"
}
```

The exact signed UTF-8 text below ends with a newline. Interpolate the actual
values without spaces, JSON reformatting or extra newlines:

```text
peerpact-external-release-v1
repo=<repo>
tag=<tag>
commit=<commit>
manifestUrl=<exact configured URL>
expiresAtMs=<integer epoch milliseconds>
sha256sums=<sha256sumsSha256>
```

The expiry must be in the future and not more than 30 days away. The
signed tag determines one immutable sibling directory; no asset URL from an
external JSON catalog is followed. For the above example, the server layout is:

```text
/stable/manifest.json
/stable/v0.2.0/SHA256SUMS
/stable/v0.2.0/SHA256SUMS.sig
/stable/v0.2.0/peerpact-plugin.tar.gz
```

`SHA256SUMS.sig` uses the existing release v1 envelope format signed with the
external authority's same key and identity/tag. Its SHA256SUMS digest must equal
the signed catalog value. The plugin tarball's exact digest must match the signed
sums. Archives are bounded and safely extracted before the existing transaction
installer, health check and rollback. A failed check/apply never marks a generation
installed. A checked catalog changed before Apply is refused; recheck explicitly.
Stable/beta eligibility uses the persisted channel, never arbitrary downgrade.
A beta operator can configure a different signed catalog path but must configure
the local release channel explicitly. The default GitHub channel logic is unchanged.

Build artifacts once per OS on trusted builders and put immutable platform assets
next to the plugin tarball. Existing GitHub release uses Linux x86_64/aarch64,
macOS arm64/x86_64, Windows x86_64. External mode in this prototype only downloads
the plugin tarball: **binary package download, verified staging, restart after
workload drain, and all-platform execution tests are a separate required change**.
Do not install arbitrary executable archives from a catalog or call a remote
installer script. Users can Check and manually Apply a signed plugin update in
PeerUI after the updater itself is installed; the standalone daemon browser still
uses its existing version endpoint and does not support external authority mode.
