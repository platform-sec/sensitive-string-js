---
'@platform-sec/sensitive-string-data': patch
'@platform-sec/sensitive-string-drizzle': patch
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-express': patch
'@platform-sec/sensitive-string-fastify': patch
'@platform-sec/sensitive-string-http': patch
'@platform-sec/sensitive-string-llm': patch
'@platform-sec/sensitive-string-nestjs': patch
'@platform-sec/sensitive-string-scrub': patch
'@platform-sec/sensitive-string-secrets': patch
'@platform-sec/sensitive-string-sops': patch
'@platform-sec/sensitive-string-typeorm': patch
'@platform-sec/sensitive-string-zod': patch
---

Imports the names core's root no longer exports from the core subpaths that hold them, each package
from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
`/reference`). Needs core 0.8.0.
