---
'@platform-sec/sensitive-string-aws-secrets': patch
'@platform-sec/sensitive-string-axios': patch
'@platform-sec/sensitive-string-azure-keyvault': patch
'@platform-sec/sensitive-string-bugsnag': patch
'@platform-sec/sensitive-string-core': patch
'@platform-sec/sensitive-string-data': patch
'@platform-sec/sensitive-string-datadog': patch
'@platform-sec/sensitive-string-decorators': patch
'@platform-sec/sensitive-string-doppler': patch
'@platform-sec/sensitive-string-drizzle': patch
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-envalid': patch
'@platform-sec/eslint-plugin-sensitive-string': patch
'@platform-sec/sensitive-string-express': patch
'@platform-sec/sensitive-string-fastify': patch
'@platform-sec/sensitive-string-fetch': patch
'@platform-sec/sensitive-string-gcp-secrets': patch
'@platform-sec/sensitive-string-got': patch
'@platform-sec/sensitive-string-http': patch
'@platform-sec/sensitive-string-infisical': patch
'@platform-sec/sensitive-string-k8s': patch
'@platform-sec/sensitive-string-kdf': patch
'@platform-sec/sensitive-string-ky': patch
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-llm': patch
'@platform-sec/sensitive-string-metrics': patch
'@platform-sec/sensitive-string-nestjs': patch
'@platform-sec/sensitive-string-newrelic': patch
'@platform-sec/sensitive-string-oci-vault': patch
'@platform-sec/sensitive-string-prisma': patch
'@platform-sec/sensitive-string-rollbar': patch
'@platform-sec/sensitive-string-scrub': patch
'@platform-sec/sensitive-string-secrets': patch
'@platform-sec/sensitive-string-sentry': patch
'@platform-sec/sensitive-string-sops': patch
'@platform-sec/sensitive-string-testing': patch
'@platform-sec/sensitive-string-typeorm': patch
'@platform-sec/sensitive-string-undici': patch
'@platform-sec/sensitive-string-vault': patch
'@platform-sec/sensitive-string-zod': patch
---

The tarballs no longer carry declaration maps (`*.d.ts.map`). They pointed at `src/*.ts` files that
no tarball ships, so an editor following one found nothing.

Packages that still set `"module": "./dist/index.js"` no longer do. The build is CommonJS, and a
bundler that read the field as ESM got CommonJS. Core and zod dropped it earlier.

Each build now empties `dist` first, so a file from an older build (for example a test fixture
from before a tsconfig excluded `src/__tests__`) cannot be packed.
