# @platform-sec/sensitive-string-vault

HashiCorp Vault and OpenBao as a `SecretSource`: every value arrives as a `SensitiveString`, the
provider response object never leaves this package, and a lease becomes a deadline bound to the
credential rather than metadata nothing enforces.

Vault goes first among the secrets managers because it is the only store in the category whose API
supplies everything the lifetime and revocation design needs: `lease_duration`, `renewable`,
server-side revocation, and response wrapping. The other providers are subsets of it.

## Installation

```bash
pnpm add @platform-sec/sensitive-string-vault
```

## Requirements

- Node.js 22.12+
- `@platform-sec/sensitive-string-core` (peer dependency)
- `@platform-sec/sensitive-string-secrets` (peer dependency)

Both are peers rather than regular dependencies, so one install serves the application and this
package. Two copies of core over one lite share the class; two copies of lite refuse each other's
values, as the core README's "Process-global state" section describes. The shared layer is a peer for the same reason: it exports error classes, and
two copies break `instanceof SecretPayloadError`.

There is no vendor SDK. The API surface this package needs is a handful of endpoints over `fetch`,
so the transport is built in and the interface is exported for a caller who wants their own with
retries, mTLS or a proxy already configured.

## Usage

```typescript
import { VaultSecretSource } from '@platform-sec/sensitive-string-vault';

const vault = new VaultSecretSource({
  endpoint: 'https://vault.internal:8200',
  token: vaultToken,                       // SensitiveString<'credential'>
  namespace: 'engineering',                // Vault Enterprise only
  mounts: [{ path: 'kv', kv: 2 }],
  onLoad: (event) => audit.info('secret.load', event),
});

const db = await vault.getJson('kv/prod/db', {
  fields: { username: 'sensitive', password: 'credential' },
});

db.fields.password;   // SensitiveString<credential:kv/prod/db#password>
```

### Dynamic secrets, where the lease is real

```typescript
const lease = await vault.dynamic('database/creds/app-readonly');

lease.fields.get('password');   // ttl taken from lease_duration
lease.leaseId;                  // a string, and not a secret
await lease.renew(1_800_000);   // milliseconds in, milliseconds out
await lease.revoke();
```

### Response wrapping

```typescript
const wrapped = await vault.getWrapped('kv/prod/db', 60);
// hand wrapped.token to the service that should read the secret

const secret = await vault.unwrap(wrapped.token, { fallback: 'credential' });
```

### Writing

```typescript
import { putJson } from '@platform-sec/sensitive-string-secrets/write';

await putJson(vault, 'kv/prod/db', { password: rotated }, {
  context: { name: 'rotate-db-credential', reason: 'scheduled rotation' },
});
```

A Vault KV path holds named fields, so `put` with a single value is refused rather than guessing a
field name. The marker refusal, the required context and the read-back verification are all in the
shared write guard.

## Configuration

| Option | What it does |
|---|---|
| `endpoint` | The API base. Ignored when `transport` is supplied. |
| `transport` | Your own transport, for retries, mTLS or a proxy. |
| `token` | The client token, as a `SensitiveString<'credential'>`. |
| `namespace` | Vault Enterprise namespace. Rejected under `flavor: 'openbao'`. |
| `flavor` | `'vault'` (default) or `'openbao'`. Required rather than detected. |
| `mounts` | Which mounts run KV v1 and which run KV v2. |
| `defaultKv` | The engine version for a mount that is not listed. Defaults to 2. |
| `cache` | `{ ttl, staleOnError }`, from the shared layer. |
| `onLoad` | One event per load. Carries no secret material. |
| `onAuthError` | Called when a token renewal fails. |
| `tokenRenewal` | `{ intervalMs, incrementMs }`. Off unless configured. |

### The KV engine version is configured, not guessed

KV v2 nests the payload at `data.data` with metadata at `data.metadata`, and KV v1 puts it at `data`.
Getting it wrong yields a payload whose fields are `data` and `metadata` rather than the ones you
declared, so the mount version is explicit and a mismatch produces a diagnostic naming the likely
cause instead of a confusing classification result.

KV v1 overwrites in place and has no versions, so a read reports `unversioned` rather than echoing
back whatever alias you asked for, and asking for a specific version against a KV v1 mount is refused
instead of silently returning the current value.

### A KV read binds no deadline

Measured on Vault 1.21.4 and OpenBao 2.6.2: a KV v2 read reports `lease_duration: 0`, and a **KV v1
read reports 2764800**, the mount's default TTL. Neither is an expiry of the secret. `lease_id` is
empty for both, so there is no lease to renew or revoke and nothing stops working when the number
runs out.

So a KV read binds nothing, and the reported duration goes on `ResolvedSecretRef.metadata` where an
audit trail can have it without anything enforcing it. Binding the v1 number would expire a perfectly
valid credential after 32 days for no reason. The lease id, not the duration, is what says a lease
exists, and `dynamic()` is where one is real.

### The client token

`token` takes a `SensitiveString<'credential'>` and nothing else. Accepting a plain string as well
would be convenient and would mean the one value that unlocks every other one is the one value not
covered. It is revealed once per request, under a reveal context named by this package that inherits
whatever ambient context is active, so the reveal reaches your audit sink under the name
`vault-request` rather than disappearing.

With this package's own transport the reveal states where the token goes: `tags.sink: 'http'` and
the host of the URL it sends to, as the HTTP integrations write them. A token built with core's
`destinations` is therefore checked against that host, and refused toward any other before a
request is built:

```ts
const token = new SensitiveString(raw, 'credential', 'token', {
  destinations: { hosts: ['vault.internal:8200'] },
});
```

A `transport` of your own states no destination, because where it sends the request is its own
business, so a host-bound token refuses it. Tag the context yourself if you bind the token and bring
a transport.

An endpoint whose own host is not the host of the URL the request would go to, such as `https://`
alone or a host with no scheme, is refused with a `TypeError` at construction, before the token is
revealed. The check is made toward that host, and again toward each host a redirect is followed
to, and two things can carry the request past it. A `fetch` of your own is trusted to send to the
URL it is handed, and one that does not honour `redirect: 'manual'` follows redirects past every
check below. A proxy installed through Node's global dispatcher or `NODE_USE_ENV_PROXY` is not
seen, so the token is revealed into it as though the request were direct, and for an `http://`
endpoint the proxy reads it.

The default transport follows redirects itself rather than leaving them to `fetch`, which follows
one to another origin and sends `X-Vault-Token` along: the Fetch specification strips only
`Authorization` at an origin boundary. A redirect within the endpoint's origin is followed, keeping
the method and body on a 307 or 308 and dropping both on a 303 (and on a 301 or 302 after a POST),
as `fetch` does, up to five hops. A redirect to another origin, the same host under another scheme
or port included, is refused with `VaultRedirectError` before anything is sent there, unless its
host is listed, and even then over the endpoint's scheme only, so an `https://` endpoint never sends
the token over `http://`. A followed hop to another host reveals the token again under that host,
so a token bound with core's `destinations` must name it too, and the audit shows each host the
token went to. A location carrying credentials is refused, whatever its origin:

```ts
new VaultSecretSource({
  endpoint: 'https://vault-1.internal:8200',
  token,
  // HA standbys redirect to the active node when request forwarding is off.
  allowedRedirectHosts: ['vault-2.internal:8200', 'vault-3.internal:8200'],
});
```

A token from AppRole or Kubernetes auth has its own lease. `tokenRenewal` renews it on a timer, and a
renewal failure is surfaced through `onAuthError` rather than retried silently until the token dies.

## OpenBao

OpenBao is the Linux Foundation fork of Vault, taken from the codebase before the license change. For
everything this package does it is the same API, so it is a flavor rather than a second package: a
separate package would be a re-export under a different name and would double a test matrix that has
nothing different to test.

```typescript
const bao = new VaultSecretSource({
  flavor: 'openbao',
  endpoint: 'https://openbao.internal:8200',
  token: baoToken,
});
```

`flavor` is required rather than detected. Detection would mean a response from the server decides
how the client behaves, and what is being decided is which compatibility assumptions hold.

### Compatibility

Measured on Vault 1.21.4 Community Edition and OpenBao 2.6.2, both dev-mode containers.

| Area | Vault | OpenBao | What this package does | Verified against |
|---|---|---|---|---|
| Namespaces | Enterprise feature, `X-Vault-Namespace`. Community Edition ignores the header | Not present. The header turns a 200 into a 404 | `namespace` under `flavor: 'openbao'` throws at construction | Vault 1.21.4 CE, OpenBao 2.6.2 |
| Token header | `X-Vault-Token` | `X-Vault-Token`. `X-Bao-Token` is refused with 403 | sends `X-Vault-Token` for both | Vault 1.21.4 CE, OpenBao 2.6.2 |
| KV v2 read shape | `data.data` with `data.metadata.version` | identical | one parser for both | Vault 1.21.4 CE, OpenBao 2.6.2 |
| Response wrapping | `X-Vault-Wrap-TTL`, `wrap_info.token`, `sys/wrapping/unwrap` | identical | one code path for both | Vault 1.21.4 CE, OpenBao 2.6.2 |
| Version reporting | `sys/health` version string, 1.x series | `sys/health` version string, 2.x series | recorded on metadata, never used to switch behaviour | Vault 1.21.4 CE, OpenBao 2.6.2 |
| Enterprise-only backends | Some | None | out of scope either way | not applicable |

A row with no version is a row nobody has checked. A compatibility claim made once is a claim that
rots, so the table is also in code as `FLAVOR_DIVERGENCE`, and CI runs the suite against both servers
in a container matrix.

Two rows moved when they were measured, and both moved in a useful direction.

`X-Bao-Token` is not an accepted alias. OpenBao 2.6.2 answers it with 403, so `X-Vault-Token` is the
compatible header because it is the only header either server accepts.

The namespace row is the one with teeth, and the silent wrong-secret case is not OpenBao's. OpenBao
2.6.2 does not ignore `X-Vault-Namespace`: a read that answers 200 without it answers 404 with it, so
a caller notices. **Vault 1.21.4 Community Edition accepts the header, ignores it, and serves the
root namespace with a 200.** So a deployment that sets `namespace` against a Community Edition
server, believing it to be Enterprise, reads a different secret than it thinks and nothing says so.
This package cannot tell Community from Enterprise without letting a server response decide how the
client behaves, which is the thing the flavor flag exists to avoid, so the OpenBao case throws at
construction and the Vault Community case is this paragraph.

## Labels

A label is the logical path within the store: `kv/prod/db#password`, never
`https://vault.internal:8200/v1/kv/data/prod/db`. The endpoint carries an internal hostname and port,
and a label appears in every log line that touches the value.

A path that is a URL is refused rather than half-normalized, because silently stripping the endpoint
would also leave a request path that does not exist.

## What this does not protect against

- **Instances already handed out.** `refresh()` and a lease revocation evict the cache; they cannot
  reach the values a caller already holds. Vault's `sys/leases/revoke` is stronger than anything
  local, which is why the gap is smaller here than for stores without server-side revocation, but a
  local in-flight request holding the credential continues with it until Vault stops accepting it.
- **Single-use wrapping tokens.** A wrapping token is single-use server-side, and this package models
  it as a normal credential with the wrap TTL. The count is not enforced locally.
- **KV v1 versions.** KV v1 overwrites in place and has no versions, so a read and a write both
  report `'unversioned'` rather than inventing a number that means nothing. A write's read-back
  verification reads the current value, which is what makes it work against such a mount.
- **A response body reaching a log through your own transport.** This package consumes the response
  and returns only the decoded body plus a status, and no error it throws carries a body. A transport
  you supply is yours to keep quiet.
- **What the runtime hands an observer.** The default transport uses Node's own `fetch` (undici).
  Under `NODE_DEBUG=http,https,net,tls,fetch,undici` it prints the URL with its query string (only
  `version`, for a pinned read) and the status, and never a header or a body, measured on Node 22.23
  with undici 6.29.1. A `diagnostics_channel` subscriber is handed more. `undici:client:sendHeaders`
  and every `undici:request:*` message carry the request headers, `X-Vault-Token` included, and the
  response bytes are reachable from that request object until this package has read them. An APM
  agent that records outgoing request headers therefore records the token, so configure it to drop
  `X-Vault-Token`. `src/__tests__/real-fetch.test.ts` pins the `NODE_DEBUG` output and the header.
- **Memory dumps and heap persistence before GC**, which is the library-wide limitation.

A Vault API failure does carry Vault's own `errors` array, which describes policy and paths rather
than values. That is a deliberate exception to the rule that nothing here carries provider output:
without it, an operator debugging a denied read has a status code and nothing else. Pass
`includeServerErrors: false` to `fetchTransport` for a deployment that would rather have less.

## Testing

No test in this package calls a live Vault. The suite runs against a fake transport driven by
recorded response fixtures, and every secret-bearing field in a fixture carries a canary, so a
fixture that leaks through a code path is caught by the same sweep that would catch a real leak.

The container matrix against real Vault and OpenBao servers is a second tier and is not required for
the unit suite to pass locally.

## License

MIT
