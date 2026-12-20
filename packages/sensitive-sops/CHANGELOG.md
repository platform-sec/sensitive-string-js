# @platform-sec/sensitive-string-sops

## 0.3.0

### Minor Changes

- 2483778: Imports the names core's root no longer exports from the core subpaths that hold them, each package
  from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
  `/reference`). Needs core 0.8.0.

### Patch Changes

- Updated dependencies [5008279]
- Updated dependencies [2483778]
  - @platform-sec/sensitive-string-core@0.8.0
  - @platform-sec/sensitive-string-secrets@0.4.0

## 0.2.0

### Minor Changes

- b8af583: **Breaking for code that passed a key nobody reads.** The packages that compile a classification
  spec of their own now refuse a key they do not read, with a `TypeError` naming it, as core's wrap
  does: an `EnvSpec` reads `fields`, `rules`, `fallback` and `label`; `defineSchema()`'s specification
  reads `fields`, `rules` and `fallback` (`{ ..., strictWrites: true }` there was dropped, since the
  option belongs to the second argument); a secret source's `get()` reads `klass`, `label` and `ttl`,
  and `getJson()` and `getAll()` read `fields`, `rules`, `fallback`, `label` and `ttl`, refused
  before the provider is asked; and SOPS `derive` reads `encryptedAs`, `rules` and `allowDemotion`,
  refused when the source is built. `{ klass, options: { ttl } }` or `{ fallback, options: { ttl } }`
  loaded or fetched with no lifetime and no error before. A rule carrying a key other than `pattern`
  and `klass` is refused through core's compiler in each of them.

### Patch Changes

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

- 98b9030: The secret sources read their options, references and classification specs through `ownOptions()`,
  so an option the caller left out stays absent after a merge of untrusted JSON has written
  `{"__proto__": {...}}` somewhere in the process. Before, the option was read from
  `Object.prototype`:

  - an inherited `endpoint` sent the source's token to another host (Doppler, Infisical, Vault);
  - an inherited `binary` or `env.PATH` ran another program with `SOPS_AGE_KEY` set;
  - an inherited `fallback`, `fields` or `rules` left a secret field plain;
  - an inherited `allowRenewal`, `staleOnError` or `lifetime` kept a secret past its expiry;
  - an inherited `version`, `namespace`, `project` or `vaultId` read a different secret.

  `normalizeRef()` now returns a null-prototype object, so a custom provider that calls
  `ref.hasOwnProperty()` on it should use `Object.hasOwn()`. An unknown Kubernetes secret type now
  throws a `TypeError` naming the type.

  Responses from a provider's SDK or API are still read as they arrive.

- 0e5ec4c: Each subpath's types resolve under TypeScript's node10 resolution, the default of a project that
  sets only `"module": "commonjs"`, through a `typesVersions` map. Such a project could not import a
  subpath's types before, and a consumer of vault lost the type it imports from `secrets/write`.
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
- Updated dependencies [6c7b52c]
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
- Updated dependencies [98b9030]
- Updated dependencies [b036749]
- Updated dependencies [e534f2e]
- Updated dependencies [b8af583]
- Updated dependencies [0e5ec4c]
- Updated dependencies [d256bc6]
- Updated dependencies [2ef7e92]
- Updated dependencies [8082cf7]
- Updated dependencies [c1cd07e]
- Updated dependencies [4327c52]
  - @platform-sec/sensitive-string-core@0.7.0
  - @platform-sec/sensitive-string-secrets@0.3.0

## 0.1.1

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
  - @platform-sec/sensitive-string-secrets@0.2.0

## 0.1.0

### Minor Changes

- Establish the initial public package baseline. The root changelog records the development
  history leading to this version.
