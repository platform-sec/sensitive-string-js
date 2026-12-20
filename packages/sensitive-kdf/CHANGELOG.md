# @platform-sec/sensitive-string-kdf

## 0.2.2

### Patch Changes

- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

## 0.2.1

### Patch Changes

- 3769925: The data-layer, configuration, hashing, decorator, Zod and testing packages read their options
  and specs through `ownOptions()`, so an option the caller left out stays absent after a merge of
  untrusted JSON has written `{"__proto__": {...}}` somewhere in the process. Before, the option was
  read from `Object.prototype`:

  - an inherited `refuse: false`, `detectUnwrapped: false` or `allowCachedPlaintext` turned a
    parameter guard or a schema check off (Drizzle, Prisma, TypeORM);
  - an inherited `keys` or `fields` returned a classified column or variable as plaintext;
  - an inherited `tags.sink` satisfied a destination binding;
  - an inherited `source`, `files` or `sensitiveDefault` loaded or defaulted secrets nobody named;
  - an inherited bcrypt `rounds` or argon2 cost stored a weaker hash, and `needsRehash()` hid it;
  - an inherited `value` or `customPattern` made a test's leak check pass.

  Options passed as a class instance now keep their getters where these packages used to spread
  them (TypeORM's `defineSchema()` defaults and `schema.column()`, `@Sensitive`). TypeORM's
  `schema.spec` is the copy, envalid's validator specs have a null prototype, and
  `zConditionalSensitive(null)` throws the configuration error.

- 78d12cb: The integrations refuse a sensitive value that is not a `SensitiveString`, such as a value of a
  class from `createSensitive()` or `bindSensitive()`, or one from another copy of the library,
  instead of taking it for plain data. Before, such a value failed their `instanceof SensitiveString`
  test and went on without an error: sensitive-data's parameter guard let it reach the driver,
  which bound its redaction marker; a TypeORM column stored the marker; sensitive-http sent its
  `klass` and `label` as a request body, or a custom marker as a header; sensitive-envalid left the
  variable out of the child's environment; sensitive-prisma passed it on in the query arguments; and
  the NestJS pipe walked into it as an object.
  The value never left as plaintext. Drizzle, kdf, the decorators and `put()` already refused it,
  under messages that named the wrong problem. Each now throws `NotSensitiveStringError`, or
  `ForeignCopyError` for another copy's value. sensitive-data's `findUnsafeParameter` and
  `redactParameters` and sensitive-env's `carriesRedactionMarker` treat any sensitive value as
  they treat a `SensitiveString`, since they refuse or censor rather than reveal.

  Core exports the check they use, `isSensitiveStringValue(value, operation)`, and
  `NotSensitiveStringError`. Lite's `isSensitiveValue(value, operation)`, which answers for a value
  of any class and refuses another copy's, is public and exported from both roots.

- 6c7b52c: Each package's range on another package of this repository starts at that package's current
  version. A package released after a core patch that added a name it imports therefore requires
  that patch. Before, the range kept its old floor until a release fell outside it, so the package
  could be installed beside a core that lacked the name.
- ad4d8ce: The tarballs no longer carry declaration maps (`*.d.ts.map`). They pointed at `src/*.ts` files that
  no tarball ships, so an editor following one found nothing.

  Packages that still set `"module": "./dist/index.js"` no longer do. The build is CommonJS, and a
  bundler that read the field as ESM got CommonJS. Core and zod dropped it earlier.

  Each build now empties `dist` first, so a file from an older build (for example a test fixture
  from before a tsconfig excluded `src/__tests__`) cannot be packed.

- Updated dependencies [2e35f0f]
- Updated dependencies [34b0231]
- Updated dependencies [aa3af6d]
- Updated dependencies [22de47f]
- Updated dependencies [7772944]
- Updated dependencies [0a9f2ae]
- Updated dependencies [30a1109]
- Updated dependencies [3220840]
- Updated dependencies [9381298]
- Updated dependencies [0e5ec4c]
- Updated dependencies [0e5ec4c]
- Updated dependencies [78d12cb]
- Updated dependencies [b95727c]
- Updated dependencies [134574e]
- Updated dependencies [4413e53]
- Updated dependencies [539f191]
- Updated dependencies [1b38b64]
- Updated dependencies [e63ff6e]
- Updated dependencies [a491b5c]
- Updated dependencies [5fb98f7]
- Updated dependencies [5fb98f7]
- Updated dependencies [5868297]
- Updated dependencies [9377560]
- Updated dependencies [ad4d8ce]
- Updated dependencies [806b848]
- Updated dependencies [431f3d6]
- Updated dependencies [dd59297]
- Updated dependencies [6be32d4]
- Updated dependencies [d256bc6]
- Updated dependencies [2ef7e92]
- Updated dependencies [8082cf7]
- Updated dependencies [c1cd07e]
- Updated dependencies [4327c52]
  - @platform-sec/sensitive-string-core@0.7.0

## 0.2.0

### Minor Changes

- f8377ff: A `kdf` package: password hashing with Argon2, bcrypt or scrypt, and the stored hash wrapped as a
  credential.

  ROADMAP 1.2, the half that cannot live in `core`. Argon2 and bcrypt are native modules and `core`
  has no runtime dependencies (rule R7), so `hashForStorage` and `verifyHash` ship here, as free
  functions rather than as methods, with both modules optional peer dependencies. An application that
  installs neither still hashes with scrypt, which `node:crypto` computes, and that is what makes the
  package usable in an environment where a native build is not an option.

  Reading a protected password goes through `core`'s ordinary gate, so hashing one appears in an audit
  log as the exposure it is and a revoked password cannot be hashed. The hash itself is a fresh
  `credential` that does not inherit the password's deadline or reveal budget. It is the one place in
  this library where a derived value does not carry its source's constraints, stated here because it
  is a deviation and not an oversight: a stored hash has to outlive the password and be read on every
  login, and a salted, memory-hard hash is not a reversible copy of the value the way a fast digest of
  a guessable one is. `core`'s `hash()` inherits for exactly that reason. The case where the reasoning
  is thin is a secret an attacker can enumerate outright, a four-digit PIN, and no KDF rescues that.

  Three things the design sketch did not have. bcrypt hashes the first 72 bytes of a password and
  silently ignores the rest, so two passwords sharing a 72-byte prefix verify against each other's
  hash; this refuses the longer password on both the hashing and the verifying side, counting bytes
  rather than characters, because an error at registration is a bug report and a silent truncation is
  an authentication bypass nobody finds. The scrypt PHC string records `ln`, the base-two logarithm of
  the cost, rather than the `N=16384` the sketch wrote, which is what the format actually specifies
  and what makes a hash written here readable by something that is not this package. And a stored
  string is untrusted input, since it arrives from a database column: its parameters are bounded on
  the way back in, or one row asking for `ln=22, r=64, p=16` is a denial of service.

  Every parameter has a floor as well as a default, and a value below it is refused rather than
  quietly raised. bcrypt's rounds also has a ceiling, because it is an exponent: 20 is around thirty
  seconds per hash and 31, which bcrypt accepts, is measured in weeks.

  `needsRehash` is the other half of that. Verification reads the parameters out of the stored string,
  so a password hashed years ago keeps verifying forever; this is how an application notices that it
  should not, and rehashes at the one moment it holds the plaintext. It reports weaker, never
  different: rolling a configuration back must not rehash a fleet of passwords down to the lower
  setting, though a different algorithm family always reports, since that is the migration it exists
  for. It hashes nothing and loads no native module, which lets it answer for an algorithm the process
  cannot compute, and it cost one bug worth recording: the specification lists Argon2's parameters as
  `m,t,p` and the `argon2` package writes `m,p,t`, so a parser written from the format matches no hash
  in production. The parameters are read as a list rather than in a fixed order.

  Verification takes the algorithm and parameters from the stored hash rather than from anything
  configured today, so a store hashed under weaker parameters keeps verifying while new passwords use
  stronger ones. A wrong password answers `false`; a stored hash that cannot be read throws, because a
  corrupted column reported as a failed login is an account nobody can sign in to and nobody can
  explain. The string it could not read is never repeated in the message.

### Patch Changes

- Updated dependencies [3e054e2]
- Updated dependencies [49ad21c]
- Updated dependencies [200a5c9]
- Updated dependencies [b362710]
- Updated dependencies [aa609af]
- Updated dependencies [14ed60e]
- Updated dependencies [7de6338]
- Updated dependencies [e721fbd]
- Updated dependencies [a90709f]
- Updated dependencies [785c101]
- Updated dependencies [f8377ff]
- Updated dependencies [1eb5030]
- Updated dependencies [dfe8ae4]
- Updated dependencies [342f7e4]
- Updated dependencies [1c87ee4]
- Updated dependencies [7de3033]
- Updated dependencies [98fd326]
- Updated dependencies [f1d6d96]
- Updated dependencies [5950b87]
- Updated dependencies [b92ff33]
- Updated dependencies [dbb643a]
- Updated dependencies [59ace7a]
- Updated dependencies [29c6f87]
  - @platform-sec/sensitive-string-core@0.6.0
