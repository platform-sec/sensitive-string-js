# @platform-sec/sensitive-string-axios

axios integration for `SensitiveString`. One reveal point at the wire, the marker guard, and the
scrub that keeps a revealed credential out of the error, out of the response, and out of
`error.toJSON()`.

```bash
pnpm add @platform-sec/sensitive-string-core @platform-sec/sensitive-string-http \
         @platform-sec/sensitive-string-axios axios
```

Peer range `axios@^1.7.0`. axios 0.x is not supported: `AxiosHeaders` did not exist, and the header
normalization point this design depends on is different.

## Before and after

```typescript
// Before. Sends `Authorization: Bearer [REDACTED:credential]`, gets a 401, tells nobody why.
await axios.post('/charges', { amount, card: { number: cardNumber } },
  { headers: { Authorization: `Bearer ${token}` } });
```

```typescript
import axios from 'axios';
import { bearer, createSensitiveAxios } from '@platform-sec/sensitive-string-axios';

const api = createSensitiveAxios(axios.create({ baseURL: 'https://api.example.com' }), {
  reason: 'charge authorization',
  allowedHosts: ['api.example.com'],
  responseFields: { 'customer.email': 'sensitive' },
});

const res = await api.post('/charges', { amount, card: { number: cardNumber } }, {
  headers: { Authorization: bearer(token) },
});

res.data.customer.email; // SensitiveString<'sensitive'>, not a plain string
```

## Giving the instance a credential

axios types an instance's default headers as strings, so a wrapped value or an `apiKey()` descriptor
in `axios.create({ headers })` or on `defaults.headers.common` does not compile. The wrapper's own
`headers` option is the typed place for it:

```typescript
const api = createSensitiveAxios(axios.create({ baseURL: 'https://api.example.com' }), {
  headers: { 'x-api-key': apiKey(apiToken) },
  allowedHosts: ['api.example.com'],
});
```

It sits over `defaults.headers` and under each call's headers, and it goes through the same pipeline
as a call's header: revealed once per attempt, recorded in the plan, scrubbed on both settlement
paths, and under `allowedHosts: 'strip'` dropped at the origin boundary and not refilled on a later
hop. A wrapped value that reaches `defaults.headers.common` at run time anyway, from JavaScript or
through a cast, is still read from there and handled the same way.

## What it protects against

Measured on axios 1.20.0 against a local recording server. Each row fails against a bare axios today,
which is what makes the suite a regression test rather than an aspiration.

| Measured | What the wrapper does |
|---|---|
| a `SensitiveString` in a header, in `params`, in a JSON body, in a `URLSearchParams` body or in `defaults.headers.common` reaches the wire as `[REDACTED:credential]` | reveals before `client.request()` is called, so `AxiosHeaders` never sees an instance |
| a `Map` in a JSON body is serialized as `{}` and the field is dropped | refuses, naming the path |
| a 401 leaves the credential in `error.config.headers`, `error.config.url`, and in `error.toJSON()` | overwrites `config`, which is what `toJSON()` reads, so both are fixed by one rewrite |
| a **200** leaves it in `response.config.headers` and in `response.request` | scrubs `config` and drops `request` |
| a 302 to another origin forwards `x-api-key` verbatim | refuses the hop unless the host is in `allowedHosts` |
| a body that is not JSON is handed back as `response.data`, a raw string, with no error | throws `ResponseDecodeError` naming the URL and the content type, carrying none of the body |

## What it does not protect against

- **Encodings applied after the bytes leave the package.** gzip, protobuf, MessagePack, a stream
  body, anything the caller encrypts. The inputs are checked before encoding; the outgoing bytes are
  not re-checked.
- **The objects the caller still holds.** The wrapper never mutates the caller's request objects, so
  an instance the caller revealed themselves before the call is theirs to manage.
- **Calls made through `api.client`.** That is axios's own instance, exposed for `CancelToken`,
  adapters, interceptors and everything else this surface does not carry. A call through it has no
  guard.
- **Memory.** As everywhere in this library, a revealed string exists in the V8 heap until it is
  collected.
- **What reads the request after the reveal.** Node's `http` client publishes the request on
  `node:diagnostics_channel` before sending it, so any subscriber in the process, an APM agent's
  instrumentation included, reads the revealed headers and body. See
  [the http package](../sensitive-http/README.md#what-reads-the-request-after-the-reveal).

## Two behaviour changes

Both are conditional on the request actually carrying a `SensitiveString`, so the wrapper can be
adopted one call site at a time. With an empty plan, axios's own response and error come back
untouched, `request` included.

**`response.request` is `undefined`, and `error.request` is deleted.** A Node `ClientRequest` keeps
its own copy of the outgoing header block in internal state (`_header`, plus a `kOutHeaders` symbol)
that no supported API rewrites. Returning it would leave the credential printable through
`util.inspect(res)` after a successful call. The response type says `undefined` so a caller who reads
it is told at compile time rather than at run time.

**A response body that is not JSON is an error** when `responseFields` is configured. axios would
have handed back the raw string. Silently handing a caller a raw secret as `response.data` is the
failure this integration exists to stop.

## The proxy

axios routes through `config.proxy` when it is an object, through nothing when it is `false`, and
otherwise through whatever `proxy-from-env` reads out of `https_proxy`, `http_proxy` or `all_proxy`
under `no_proxy`. `config.proxy`, `httpAgent` and `httpsAgent` are read as axios merges them: the
call's value when it states one, the instance's (`axios.create({ proxy })`) otherwise. A proxy receives the bytes before the host does and leaves the URL untouched, so a
host check alone passes it. The wrapper resolves the effective proxy the same way axios does,
restating `proxy-from-env` 2.1.0's rules rather than importing axios's dependency, and tags it on
every reveal as `tags.proxy`. A value bound to a host with core's `destinations` then refuses
unless the proxy is a host its list names, before anything is revealed:

```typescript
const key = new SensitiveString(raw, 'credential', 'partner', {
  destinations: { hosts: ['api.partner.example', 'egress.corp.example:3128'] },
});
```

An agent on `httpAgent` or `httpsAgent` that exposes its `proxy` as a `URL` or a string, which is
what `https-proxy-agent` does, is read as a proxy for that scheme. Any other agent is opaque: the
wrapper cannot tell a keep-alive agent from a tunnelling one, reads nothing from it, and a bound
value goes through it as though the request were direct. Name the proxy in `config.proxy` if the
binding is meant to see it.

## Base URLs

A relative URL is resolved against the instance's `baseURL` before anything is revealed, and the
request is sent to exactly that URL, so `tags.host` is the host axios connects to. Under
`allowAbsoluteUrls: false`, on the call or the instance, an absolute URL is joined onto the base the
way axios joins it, and the reveal is tagged with the base's host: a value bound with core's
`destinations` to the absolute URL's host is refused rather than sent to the base. A per-call
`baseURL` is not read; the instance's is.

## Options the wrapper owns

| Option | What happens |
|---|---|
| `maxRedirects` | read as the hop budget; set to 0 on the outgoing config while the wrapper follows hops |
| `validateStatus` | wrapped **only** while following hops, so a 3xx comes back as a response for the loop to read. Every other status still goes through the caller's own predicate |
| `data`, `headers`, `params` | revealed and rebuilt; the caller's objects are not mutated |

`transformRequest` is left alone: revealing inside it would be a second reveal point for the body
only, and one reveal per outgoing value per attempt is the invariant. axios has no built-in retry, so
this package adds none and ignores the shared `retries` option.

## Full options

See [the shared package README](../sensitive-http/README.md) for `allowedHosts`,
`allowInsecureTransport`, `scanBase64`, `context`, `reason`, `log` and `responseFields`, and for the
marker guard's three encodings and what it cannot see.
