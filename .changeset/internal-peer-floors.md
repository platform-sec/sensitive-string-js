---
'@platform-sec/sensitive-string-aws-secrets': patch
'@platform-sec/sensitive-string-axios': patch
'@platform-sec/sensitive-string-azure-keyvault': patch
'@platform-sec/sensitive-string-bugsnag': patch
'@platform-sec/sensitive-string-data': patch
'@platform-sec/sensitive-string-datadog': patch
'@platform-sec/sensitive-string-decorators': patch
'@platform-sec/sensitive-string-doppler': patch
'@platform-sec/sensitive-string-drizzle': patch
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-envalid': patch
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

Each package's range on another package of this repository starts at that package's current
version. A package released after a core patch that added a name it imports therefore requires
that patch. Before, the range kept its old floor until a release fell outside it, so the package
could be installed beside a core that lacked the name.
