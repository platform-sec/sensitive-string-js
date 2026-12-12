---
'@platform-sec/eslint-plugin-sensitive-string': minor
---

The rules see values of classes other than `SensitiveString`.

- `no-stringify-sensitive`, `prefer-safe-log` and `require-reveal-context` match `Sensitive` by
  default as well as `SensitiveString`. That covers every class from `createSensitive()` and
  `bindSensitive()`. They also follow a generic subclass (`class Token<C> extends Sensitive<C>`) to
  its base: before this they missed one even of `SensitiveString`. A project type that happens to
  be named `Sensitive` is matched too, since the rules believe names.
- `no-password-fast-hash` and `require-reveal-context` check the function forms `hash()`, `hmac()`
  and `mask()` when they are imported from `@platform-sec/sensitive-string-lite` or `-core`, aliased
  or through a namespace. `hash` from `bcryptjs` is not reported. A function form inside
  `withRevealContext()` is still reported, since lite's functions never read the ambient context.
- `no-credential-equality` keeps a `reveal(undefined)` placeholder in its `equals()` suggestion,
  which a base-class value needs to compile.
- `explicit-class` documents that a class of one's own is checked only once `constructorNames`
  names it.
