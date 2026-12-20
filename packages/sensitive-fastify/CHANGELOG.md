# @platform-sec/sensitive-string-fastify

## 0.3.0

### Minor Changes

- 2483778: Imports the names core's root no longer exports from the core subpaths that hold them, each package
  from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
  `/reference`). Needs core 0.8.0.

### Patch Changes

- Updated dependencies [5008279]
  - @platform-sec/sensitive-string-core@0.8.0

## 0.2.0

### Minor Changes

- 8f7be37: **Breaking for code that passed `options`.** A field map's entry is read for `klass` and `label`.
  Core's `SensitiveFieldConfig` also allows `options`, which these packages never passed to the wrap,
  so `{ klass: 'credential', options: { ttl: 60_000 } }` typechecked and wrapped with no deadline. An
  entry carrying any other key, `options` and a misplaced `ttl` included, now throws a `TypeError`
  naming the key and the path: express's `sensitiveBody()` and `sensitiveHeaders()` when the
  middleware is built, fastify's plugin `body` and `headers` at registration, and a route's
  `config.sensitive.body` when the route is declared after the plugin, and on every request whose
  body is an object of a configured media type, as a malformed route map already was.

  The options objects are checked the same way. `sensitiveBody()` reads `fields` and `contentTypes`,
  `sensitiveHeaders()` reads `fields`, and the fastify plugin reads `body`, `contentTypes`, `headers`,
  `context`, `contextHook` and `responseFilter`, beside `prefix`, `logLevel` and `logSerializers`,
  which Fastify reads from a registration's options. `register(sensitivePlugin, { fields })`, with
  express's name for the map, registered and wrapped nothing; `{ body, options: { ttl } }` wrapped
  with no deadline. A route's `config.sensitive` is read for `body` alone, so a map written straight
  under it or a `headers` map there, both ignored before, is refused. The check is core's
  `refuseUnreadKeys()`. As in
  core's wrap, every string key below `Object.prototype` is checked, and a key set to `undefined` and
  `constructor` are taken as absent. The fastify `sensitive` schema keyword already refused an extra
  key through its meta-schema.

### Patch Changes

- c6b04bf: A body property whose name is longer than 256 characters, the most a label may be, is wrapped
  without a label instead of failing the request with a 500. Under `additionalProperties` the client
  chooses the name.
- da2569c: The HTTP clients and server integrations read their options through `ownOptions()`, so an option
  the caller left out stays absent after a merge of untrusted JSON has written
  `{"__proto__": {...}}` somewhere in the process. Before, the option was read from
  `Object.prototype`. With `allowInsecureTransport` polluted, a credential was sent over plain
  `http://`. With `allowedHosts` polluted, a redirect to the attacker's host was followed with the
  credential header still attached. An inherited request field (`proxy`, `headers`, `body`, a field
  spec's `klass` or `label`, the reveal context) was taken as if the caller had set it. Wrappers that
  pass `{ ...init }` are covered too, because a spread copy still inherits.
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

## 0.1.0

### Minor Changes

- Establish the initial public package baseline. The root changelog records the development
  history leading to this version.
