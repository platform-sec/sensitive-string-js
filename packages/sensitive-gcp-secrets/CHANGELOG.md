# @platform-sec/sensitive-string-gcp-secrets

## 0.1.3

### Patch Changes

- Updated dependencies [5008279]
- Updated dependencies [2483778]
  - @platform-sec/sensitive-string-core@0.8.0
  - @platform-sec/sensitive-string-secrets@0.4.0

## 0.1.2

### Patch Changes

- 903bf5a: A failed Secret Manager call no longer passes on the client's error, which can carry the response.

  Over the REST transport (`fallback: true`) gax pastes a failure body that is not JSON into the error
  message and keeps every failure body under a symbol, and a 200 with malformed JSON is reported with
  V8's `SyntaxError` text, which quotes the characters around the fault. A proxy reply that quoted the
  response put the secret into the error `GcpSecretSource` threw. The source now throws
  `GcpSecretError` (exported), which keeps the gRPC status on `code`, the HTTP status on
  `httpStatusCode` and the `ErrorInfo` `reason` and `domain`, and drops the message, the details, the
  metadata and the cause. `NOT_FOUND` is still an absence.

  The README now says that `GOOGLE_SDK_NODE_LOGGING=secret-manager` makes the client log every
  response, payload bytes included, before this package sees it.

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

- e534f2e: The secret sources read the provider response fields that choose or loosen what they return as
  absent when only `Object.prototype` has them. These are fields that are legitimately missing at
  times. Before, a merge of untrusted JSON that wrote `{"__proto__": {...}}` anywhere in the process
  supplied the missing field for every response:

  - an AWS secret stored as binary was returned as a polluted `SecretString`, wrapped as the
    credential;
  - an empty Kubernetes Secret gained a polluted `data` map;
  - Vault, Infisical, GCP, OCI and Key Vault took a polluted value or secret map when the response
    had none;
  - a polluted `renewable` or `lease_duration` loosened a Vault lease, and a polluted
    `nanos` or `seconds` moved a GCP deadline later.

  `responseField(target, key)` is exported from sensitive-secrets for a custom source to read its
  responses the same way. A field on a class prototype below `Object.prototype` still counts, so a
  protobuf message or SDK model reads as before. An OCI response with no secret bundle, and a Vault
  response whose `wrap_info` is `null`, now throw `SecretPayloadError` instead of a `TypeError`.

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
