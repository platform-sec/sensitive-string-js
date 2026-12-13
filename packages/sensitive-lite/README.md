# @platform-sec/sensitive-string-lite

The base class of sensitive strings, `Sensitive`, with nothing ambient. A value redacts in
`toString()`, `toJSON()` and `util.inspect()`, is read through `reveal(ctx)` with the context passed,
compares in constant time where its policy says so, and carries the guards it was given. It reads no
policy registry, no reveal context from its surroundings and no process-global switch unless its
class is bound to one.

[`@platform-sec/sensitive-string-core`](../sensitive-core/README.md) is `SensitiveString`: this
class bound to the process-wide policy registry, with every context optional and filled from the
ambient one. Use core for that. Use lite for a class of your own whose policies are fixed when it is
made, or to load the class without the registry and the features you do not use.

## Installation

```bash
pnpm add @platform-sec/sensitive-string-lite
```

Node.js 22.12 or newer. The package is CommonJS and loads through `require` and `import` alike.

Install one version, and keep the package out of a bundle that splits it across files. A copy of
another version throws `DuplicateCopyError` when it loads, naming both, since every copy shares its
process-global state. A second copy of the same version loads, as a module reset, a hot reload or a
bundler's second output file makes one, but two copies of the class cannot recognise each other's
values, so a value from another copy is refused with `ForeignCopyError` where it is handed in. Code of your own that would take a value
for plain data when it is not sensitive should check with `isSensitiveValue(value, operation)`,
which refuses another copy's value the same way, rather than with `instanceof`.

## Quick start

```typescript
import { createSensitive } from '@platform-sec/sensitive-string-lite';
import { ttlGuard, ttlGuardKind } from '@platform-sec/sensitive-string-lite/ttl';

const ApiKey = createSensitive({
  policies: {
    credential: {
      name: 'credential',
      redact: () => '[api-key]',
      requireConstantTimeEquals: true,
      checkRevealAllowed: (ctx) => {
        if (!ctx) throw new Error('Context required for an API key');
      },
    },
  },
  kinds: [ttlGuardKind],
});

const key = new ApiKey(process.env.API_KEY!, 'credential', 'api_key', {
  guards: [ttlGuard({ ttl: 15 * 60_000 })],
});

String(key);                                    // '[api-key]'
key.reveal({ name: 'call-api', reason: 'auth' }); // the context is required, never filled in
```

Revocation by label belongs to the lists a class is given, not to the process. A class whose
values should be revocable by label is given `revocationGuardKind` and a `Revocations`:

```typescript
import { Revocations, revocationGuardKind } from '@platform-sec/sensitive-string-lite/revocation';

const revocations = new Revocations();
const Token = createSensitive({ kinds: [revocationGuardKind], revocations });

const token = new Token(raw, 'credential', 'api_key');
revocations.revokeByLabel('api_key', 'rotated');
token.reveal(ctx); // throws RevokedSensitiveValueError
```

`processRevocations` are the lists the process-global `revokeByLabel()` and `revokeByPattern()`
write, which `SensitiveString` reads; a class given them is revoked with it.

A class declared as `class X extends Sensitive` is bound from its own static block with
`bindSensitive(this, options)`, which takes the options `createSensitive()` takes other than
`extend`. Bound with `options: sensitiveStringOptions`, it declares `extends (Sensitive as
SensitiveWithOptions)<C>` for its constructor's type to take `ttl` and the rest, since a call in the
static block cannot change the declared type.

## Entry points

The root exports the class, the factory, the guard API and the errors the class raises itself; each
guard's refusal is exported from its subpath. Every feature is a subpath,
loaded only when imported:

| Subpath | What it holds |
| --- | --- |
| `/ttl`, `/budget`, `/revocation` | The expiry, the reveal limits and revocation: each guard, its kind and its functions of a value |
| `/environment`, `/destination`, `/release` | The environment restrictions, destination binding and `releasedBy`, as guards and kinds |
| `/strings`, `/regex`, `/hash`, `/mask` | The operations, as functions of a value with the context required |
| `/sealing` | `sealedStorage`, `setSealing()`, `destroySealingKey()` and `isSealed()` |
| `/dev-mode`, `/hygiene`, `/redaction-observer` | Development mode, memory hygiene and the redaction observers, with each one's observer |
| `/template`, `/wrap`, `/worker` | `templateFor()`, `wrapFor()` and `workerFor()`, the builders made for a class |
| `/registry`, `/options` | The process-wide policy registry, `registryPolicies`, and `sensitiveStringOptions` |
| `/winston`, `/bson` | `sensitiveFormat()` for winston, and `SensitiveBsonError`, which every value's `toBSON()` throws |
| `/redact`, `/classification`, `/patterns`, `/redaction-marker`, `/reference`, `/derive`, `/deterministic` | The walkers, classification specs, format patterns, marker checks, secret references and keyed derivation |

An observer and a storage are handed the plaintext of every value they see, so only the package
makes them, and `createSensitive()` and `bindSensitive()` refuse any other.

See the [main README](../../README.md#bound-policies) for the full documentation.

## License

MIT
