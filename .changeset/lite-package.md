---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

A new package, `@platform-sec/sensitive-string-lite`, holds the base class `Sensitive` and everything
built on it: `createSensitive()`, `bindSensitive()`, guards and guard kinds, observers, sealing, the
operations as functions of a value, and the builders made for a class. Its root loads the class, the factory,
the guard API and the errors the class raises itself, and nothing ambient; each feature is a subpath (`/ttl`, `/budget`, `/revocation`, `/environment`,
`/destination`, `/release`, `/strings`, `/regex`, `/hash`, `/mask`, `/sealing`, `/dev-mode`,
`/hygiene`, `/redaction-observer`, `/worker`, `/wrap`, `/template` and the rest), loaded only when
imported. It reads no ambient reveal context and no policy registry unless a class is bound to one.
The base class's constructor, `fromBuffer()` and `fromOptional()` take `ClassOptions`:
`SensitiveOptions` (`guards` and `sealed`) with `SensitiveString`'s own options typed out, so a
variable typed `SensitiveStringOptions` does not compile against them either. A class from
`createSensitive()` given `options: sensitiveStringOptions` is typed to take `SensitiveString`'s
options as well, on all three, and so is the subclass an `extend` beside the reader returns; a
config held in a variable keeps that when written with `satisfies CreateSensitiveOptions` or
annotated `CreateSensitiveWithOptions`. A config with an `extend` is written in the call or with
`satisfies CreateSensitiveOptions<BoundClass>` (`CreateSensitiveWithOptions<BoundClass>` with the
reader, or the subclass is typed as refusing the options), since a bare annotation would type its
class as the base. A class bound with `bindSensitive()` and the reader declares
`extends (Sensitive as SensitiveWithOptions)<C>` for the same. Every option of `createSensitive()`
and `bindSensitive()` takes `undefined` as absent, `extend` included. `wrapFor(cls)` types its field
options as the class's own (`OptionsOf<cls>`). `SensitiveString` declares a constructor that takes
them, so its type is as it was in 0.6.1.

`@platform-sec/sensitive-string-core` is `SensitiveString`, that class bound to the policy registry
with every context optional, and it now declares the lite package as a peer dependency. Its root
exports every name it exported before. The base class, the factory, the guard API and the kinds are
imported from the lite package. The two are versioned together.

An error from an operation names the operation as it is called (`mask: ...`, `matchAll requires ...`)
rather than `SensitiveString.mask`, since a class of one's own has no such member. Development mode's
stacks skip the template tags, the wrap helpers and the worker handoff as they skip the class.
